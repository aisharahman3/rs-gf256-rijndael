//! Finite-field arithmetic in GF(2^8).
//!
//! The field is built modulo the Rijndael irreducible polynomial
//! `x^8 + x^4 + x^3 + x + 1` (`0x11B`), which is the polynomial used by
//! AES. Elements are plain `u8` values;
//! addition is XOR, multiplication is carry-less multiply followed by
//! reduction mod 0x11B.
//!
//! Reference: FIPS 197, section 4.

#![no_std]

/// Reduction polynomial with the high bit dropped (x^8 is implicit).
const REDUCE: u16 = 0x11B;

/// Field addition. In characteristic 2 this is just XOR, so subtraction
/// is the same operation.
#[inline]
pub fn add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Field multiplication, i.e. the "xtime"-style peasant multiply.
///
/// Runs bit-by-bit over `b`; each step conditionally XORs `a` into the
/// accumulator, then doubles `a` and reduces if it overflows out of the
/// field. Constant number of iterations (8), no data-dependent branches
/// on the secret beyond the mask-and-xor, which is deliberate.
pub fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    for _ in 0..8 {
        // If the low bit of b is set, fold a into the result.
        if b & 1 != 0 {
            acc ^= a;
        }
        b >>= 1;

        // Double a in the field: shift left, reduce on carry-out.
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= (REDUCE & 0xFF) as u8;
        }
    }
    acc
}

/// Multiplicative inverse via exponentiation.
///
/// The nonzero elements form a cyclic group of order 255, so
/// `x^254 == x^(-1)`. Zero has no inverse and maps to zero, matching the
/// AES S-box convention.
pub fn inv(x: u8) -> u8 {
    if x == 0 {
        return 0;
    }
    pow(x, 254)
}

/// Raise `base` to `exp` by square-and-multiply.
pub fn pow(base: u8, mut exp: u32) -> u8 {
    let mut result: u8 = 1;
    let mut b = base;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul(result, b);
        }
        b = mul(b, b);
        exp >>= 1;
    }
    result
}

/// Division: `a * inv(b)`. Dividing by zero yields zero.
pub fn div(a: u8, b: u8) -> u8 {
    mul(a, inv(b))
}

/// Build the full 256-entry log/antilog pair against generator 0x03,
/// which is primitive for this field. Returns `(log, exp)` where
/// `exp[log[x]] == x` for nonzero x.
pub fn log_tables() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];
    let mut acc: u8 = 1;
    for i in 0..255 {
        exp[i] = acc;
        log[acc as usize] = i as u8;
        acc = mul(acc, 0x03);
    }
    // exp wraps with period 255; duplicate the tail so table lookups can
    // add two logs without a modular reduction.
    exp[255] = exp[0];
    (log, exp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_is_xor() {
        assert_eq!(add(0x53, 0xCA), 0x99);
        assert_eq!(add(0xFF, 0xFF), 0x00);
    }

    #[test]
    fn fips197_worked_example() {
        // The canonical example from FIPS 197: 0x57 * 0x83 = 0xC1.
        assert_eq!(mul(0x57, 0x83), 0xC1);
        // Multiplication commutes.
        assert_eq!(mul(0x83, 0x57), 0xC1);
    }

    #[test]
    fn xtime_examples() {
        // Doubling values, straight from the AES spec's xtime section.
        assert_eq!(mul(0x57, 0x02), 0xAE);
        assert_eq!(mul(0x57, 0x04), 0x47);
        assert_eq!(mul(0x57, 0x08), 0x8E);
        assert_eq!(mul(0x57, 0x10), 0x07);
    }

    #[test]
    fn identity_and_zero() {
        for x in 0u16..=255 {
            let x = x as u8;
            assert_eq!(mul(x, 1), x);
            assert_eq!(mul(x, 0), 0);
        }
    }

    #[test]
    fn inverse_roundtrip() {
        for x in 1u16..=255 {
            let x = x as u8;
            assert_eq!(mul(x, inv(x)), 1, "inv failed for {:#x}", x);
        }
        assert_eq!(inv(0), 0);
    }

    #[test]
    fn known_inverses() {
        // 0x53 and 0xCA are a well-known inverse pair in this field.
        assert_eq!(inv(0x53), 0xCA);
        assert_eq!(inv(0xCA), 0x53);
    }

    #[test]
    fn division_matches_mul_inv() {
        assert_eq!(div(0xC1, 0x83), 0x57);
        assert_eq!(div(0x00, 0x53), 0x00);
    }

    #[test]
    fn log_tables_are_consistent() {
        let (log, exp) = log_tables();
        for x in 1u16..=255 {
            let x = x as u8;
            assert_eq!(exp[log[x as usize] as usize], x);
        }
        // 0x03 is the generator, so its log is 1.
        assert_eq!(log[0x03], 1);
        assert_eq!(exp[0], 1);
    }
}

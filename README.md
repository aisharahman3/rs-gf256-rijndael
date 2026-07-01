# gf256-rijndael

Small, dependency-free implementation of finite-field arithmetic over
**GF(2^8)** using the Rijndael/AES reduction polynomial `0x11B`
(`x^8 + x^4 + x^3 + x + 1`).

Elements are `u8`. Addition is XOR; multiplication is the bitwise peasant
multiply with reduction. Inverses are computed by exponentiation
(`x^254 = x^-1`), which avoids shipping a precomputed table but is still
cheap for byte-sized inputs.

## Usage

```rust
use gf256_rijndael::{mul, inv, div};

assert_eq!(mul(0x57, 0x83), 0xC1); // FIPS 197 worked example
assert_eq!(inv(0x53), 0xCA);
assert_eq!(div(0xC1, 0x83), 0x57);
```

If you need repeated multiplications, `log_tables()` returns a matched
log/antilog pair generated from `0x03` (a primitive element) so you can
turn a multiply into two lookups and an add.

`#![no_std]` — usable in embedded contexts.

## Reference

FIPS 197 (Advanced Encryption Standard), section 4, "Mathematical
Preliminaries".

## License

BSD-3-Clause. See `LICENSE`.

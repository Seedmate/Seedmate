# crypto/ - trezor-crypto as used by Seedmate

These files come from trezor-crypto (`crypto/` of
https://github.com/trezor/trezor-firmware), MIT License, see `LICENSE`. The
AES / GCM files of `aes/` are Brian Gladman's (https://github.com/BrianGladman/aes),
as vendored by trezor-crypto, with their own license in their headers;
RIPEMD-160 came to trezor-crypto from Dwayne C. Litzenberger's public domain
code, adapted by Pieter Wuille (see the header of `ripemd160.c`).

Only what the firmware and its host tests use is kept; the rest of the
library (BIP39, Ed25519, SHA-3, Base58, the random source, signing...) was
removed on 2026-11-15. The firmware has its own SHA-256 / SHA-512, HMAC and
PBKDF2 (`../sha256.c`, `../sha512.c`, `../kdf.c`) and does the signing in
`../psbt_sign.c`.

The files were compared with upstream on 2026-11-16, function by function
(`../../docs/security-audit.md`, section 11). What differs:

| File | Against upstream |
|---|---|
| `bignum.c/h`, `consteq.c/h`, `ripemd160.c/h`, `segwit_addr.c/h`, `memzero.h` | Identical |
| `aes/` | Identical except five edits marked "Seedmate": `#undef v2` in `aestab.c` (the project defines `v2` on the command line), the 256 bit key schedule only and one GHASH function for header and data in `aesgcm.c`, and in `aesgcm.c` since 2026-12-05 a tag length of 1 to 16 bytes only and, when the tag does not match, the decrypted buffer and the computed tag wiped (independent audit IND-H10), and since 2026-12-06 the high bits of the two lengths in the GHASH length block in their right bytes (upstream swapped them in the 32 bit branch; only from 512 MiB, audit IND-M10), and since 2026-12-20 `gcm_end()` wipes the context with `memzero()` instead of `memset()`, which the compiler may drop (AI audit F-012) |
| `options.h`, `secp256k1.c/h`, `ecdsa.h`, `bip32.h` | Trimmed: other curves, hashers and declarations removed; the curve constants are untouched. `options.h`: `USE_INVERSE_FAST` is 0 since 2026-11-20 (marked "Seedmate"), so `bn_inverse()` is upstream's constant time version (Fermat) instead of the fast one, whose time depends on the value, here the ECDSA nonce (independent audit IND-H9; not exploitable on this device, changed because it costs nothing: 700 B less flash, a little slower per derivation and signature) |
| `ecdsa.c` | Trimmed to the 16 functions of public key arithmetic (no signing, verification, recovery or DER); the formulas are upstream's statement for statement, with these changes: `curve_to_jacobian()` sets z = 1 instead of a random z, and `point_multiply()` indexes its table directly instead of `point_select()` (both protections against power and EM analysis removed, audit C1 / C2, decided on 2026-11-16 and again for the independent audit IND-H9 on 2026-11-23: the device keeps no secrets and a loaded seed is on screen two key presses away, `docs/security-audit.md` section 16; marked "Seedmate" in the code); `ecdsa_read_pubkey()` refuses a NULL curve; `ecdsa_get_public_key33()` wipes one more buffer. Upstream's three `assert()` were put back on 2026-11-19 (audit C3) |
| `bip32.c` | Trimmed (18 functions removed) and adapted: the HMAC is the firmware's `HmacSha512()`, working variables are locals and are wiped, the key validation refuses a curve without parameters, `hdnode_get_address_raw()` uses the firmware's hashes. The derivation is upstream's algorithm |
| `fault_handler_noop.c` | Host tests only; the firmware has its own `tc_fault_handler()` in `../main.c`, which wipes the RAM and stops the device |

Do not edit these files beyond what is needed; mark any change "Seedmate" and
add it to this table.

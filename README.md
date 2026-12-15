# password-manager

Local encrypted password vault for the terminal.

**Language:** Rust · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- Master password -> Argon2id -> key; vault encrypted with XChaCha20-Poly1305
- add / get / list / rm / generate; copy to clipboard with auto-clear
- Zeroize secrets in memory; no plaintext ever touches disk

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.

# password-manager

Local encrypted password vault for the terminal.

**Version:** 0.1.0 · **Platform:** Linux, with local X11 for clipboard commands

## Build and demo

Use rustup and a C build toolchain (`cc` and `make`). The build uses the Rust
version in `rust-toolchain.toml` and bundles libsodium through its maintained
Rust bindings. Both Argon2id and XChaCha20-Poly1305 use that library. Its
historical security assessment covers earlier upstream versions.
[Libsodium security assessment](https://www.privateinternetaccess.com/blog/libsodium-v1-0-12-and-v1-0-13-security-assessment/)

```sh
./demo.sh
```

The demo builds the CLI, walks through all five commands with a disposable
vault, and removes that vault on exit. Use the fake inputs it suggests. For
clipboard commands, paste into an unsaved text field before the 30 seconds
elapse, or press Ctrl-C to release the selection early.

```sh
cargo build --release --locked
cargo test --locked
target/release/password-manager --help
```

| Command | Behavior |
| --- | --- |
| `add` | Prompts for a label and password. Creates the vault on first use. |
| `get` | Copies the selected password to the clipboard. |
| `list` | Shows labels on the controlling terminal. |
| `rm` | Removes an entry by label. |
| `generate [length]` | Copies a random password without opening the vault. Default 24 characters, range 16–128. |

The default vault is `$XDG_DATA_HOME/password-manager/passwords.vault` or
`~/.local/share/password-manager/passwords.vault` when `XDG_DATA_HOME` is
unset. Set `PASSWORD_MANAGER_DIR` to an absolute path to use a separate vault.
Vault commands need a controlling terminal and sufficient Linux locked-memory
allowance for the 64 MiB Argon2 workspace plus process overhead.

See [the format and threat model](DESIGN.md) for the security boundaries.

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.

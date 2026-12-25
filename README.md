# password-manager

Local encrypted password vault for the terminal. This is a learning
project. It has not been security-audited. Linux with local X11 only.

**Version:** 0.1.1

## Install from source

On Debian or Ubuntu, install the system dependencies first.

```sh
sudo apt-get update
sudo apt-get install -y build-essential ca-certificates curl git
```

If you don't have rustup, install it in your home directory. [Rust installation](https://rust-lang.org/tools/install/)

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

Clone and install the CLI. Rustup reads the pinned toolchain from
`rust-toolchain.toml`. The build bundles libsodium for Argon2id and
XChaCha20-Poly1305.

```sh
git clone https://github.com/zxndmxn/password-manager.git
cd password-manager
cargo install --path . --locked
password-manager --version
```

The version command prints `password-manager 0.1.1`. Command exit codes are
`0` for success and `1` for a reported error, including invalid arguments.

## Demo and tests

```sh
./demo.sh
```

The demo builds the CLI, walks through all seven commands with a disposable
vault, and removes that vault on exit. Use the fake inputs it suggests. For
clipboard commands, paste into an unsaved text field before the 30 seconds
elapse, or press Ctrl-C to release the selection early.

```sh
cargo test --locked
password-manager --help
```

| Command | Behavior |
| --- | --- |
| `add` | Prompts for a label and password. Creates the vault on first use. |
| `get` | Copies the selected password to the clipboard. |
| `list` | Shows labels on the controlling terminal. |
| `rm` | Removes an entry by label. |
| `update` | Replaces the password for an existing label. |
| `change-master` | Prompts for the current passphrase and a new passphrase twice, then re-encrypts the vault under a fresh salt and key. |
| `generate [length]` | Copies a random password without opening the vault. Default 24 characters, range 16–128. |

The default vault is `$XDG_DATA_HOME/password-manager/passwords.vault` or
`~/.local/share/password-manager/passwords.vault` when `XDG_DATA_HOME` is
unset. Set `PASSWORD_MANAGER_DIR` to an absolute path to use a separate vault.
Keep the vault on a trusted local filesystem in a directory owned by you.
Vault commands check for a 96 MiB soft Linux locked-memory limit before
prompting. This covers the 64 MiB Argon2 workspace and process overhead. In
Bash, use `ulimit -Hl` to see the hard limit in KiB. If it is at least
98304, run `ulimit -Sl 98304` in the same shell before retrying. If the hard
limit is lower and your login uses `pam_limits`, an administrator can add
this line to `/etc/security/limits.d/90-password-manager.conf`. Replace
`YOUR_LOGIN` with your username, then log out and back in.
[Linux-PAM limits.conf](https://www.man7.org/linux/man-pages/man5/limits.conf.5.html)

```text
YOUR_LOGIN - memlock 98304
```

Both clipboard commands mark selections with the same secret hint as
KeePassXC. CopyQ 17.0.0 skipped both commands in an isolated default
profile. Clipboard managers and custom CopyQ rules that ignore the hint
can retain copied passwords after the selection expires.
[CopyQ clipboard security](https://copyq.readthedocs.io/en/stable/security.html)

See [the format and threat model](DESIGN.md) for the security boundaries.

The project is available under the [MIT License](LICENSE).

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.

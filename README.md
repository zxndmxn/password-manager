# password-manager

**Keeps your passwords in one encrypted file and hands you one at a time, for 30 seconds.**

**A learning project, not audited. Linux with X11 only.**

<img src="docs/hero.svg" width="480" alt="An unreadable vault file opens into four labelled keys. The email key is on the clipboard for 30 seconds.">

A terminal vault in Rust. No telemetry.

## Try it

A throwaway vault holding four fake entries. Nothing you type is shown:

```
$ password-manager list
Master passphrase: 
bank
email
library card
wifi
$ password-manager get
Master passphrase: 
Label: 
Copied for up to 30 seconds. Press Ctrl-C to clear early.
Marked secret. CopyQ and other clipboard managers can retain it if they ignore the hint.
Clipboard released.
```

From the cloned folder, `./demo.sh` walks through all seven commands with a disposable vault and removes it on exit. Use the fake inputs it suggests.

## Install

Needs git, a C compiler and [rustup](https://rust-lang.org/tools/install/), which reads the pinned toolchain from `rust-toolchain.toml`.

```
git clone https://github.com/zxndmxn/password-manager
cd password-manager
cargo install --path . --locked
password-manager --version    # password-manager 0.1.2
```

<details>
<summary><b>Prebuilt Linux x86-64 binary</b></summary>

The release binary requires glibc 2.34 or later.

```sh
release=https://github.com/zxndmxn/password-manager/releases/download/v0.1.2
curl -fsSLO "$release/password-manager-linux-amd64"
curl -fsSLO "$release/SHA256SUMS"
sha256sum -c SHA256SUMS
chmod +x password-manager-linux-amd64
./password-manager-linux-amd64 --version
```

</details>

## Use

| Command | What it does |
| --- | --- |
| `add` | Asks for a label and password. Creates the vault on first use. |
| `get` | Copies one password to the clipboard. |
| `list` | Shows the labels. |
| `update` | Replaces the password for a label. |
| `rm` | Removes an entry. |
| `change-master` | Sets a new passphrase and re-encrypts the vault under a fresh salt and key. |
| `generate [length]` | Copies a random password without opening the vault. 24 characters unless you say 16 to 128. |

Exit `0` success, `1` any error, including bad arguments.

## Limits

**There is no recovery key.** Forget the passphrase and the vault stays shut. Someone who steals the file can guess at the passphrase offline, so make it long and unique.

Other programs can read the clipboard during those 30 seconds, and one that ignores the secret hint can keep a copy. [DESIGN.md](DESIGN.md) has the file format and the full threat model.

<details>
<summary><b>Setting up a fresh Debian or Ubuntu</b></summary>

```
sudo apt-get update
sudo apt-get install -y build-essential ca-certificates curl git
```

If you don't have rustup, install it in your home directory:

```
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain none
. "$HOME/.cargo/env"
```

The build bundles libsodium for Argon2id and XChaCha20-Poly1305.

</details>

<details>
<summary><b>Where the vault lives</b></summary>

`$XDG_DATA_HOME/password-manager/passwords.vault`, or `~/.local/share/password-manager/passwords.vault` when `XDG_DATA_HOME` is unset. Set `PASSWORD_MANAGER_DIR` to an absolute path to use a separate vault. Keep it on a trusted local filesystem in a directory owned by you.

</details>

<details>
<summary><b>If it asks for more locked memory</b></summary>

Vault commands check for a 96 MiB soft Linux locked-memory limit before prompting. This covers the 64 MiB Argon2 workspace and process overhead.

In Bash, `ulimit -Hl` shows the hard limit in KiB. If it is at least 98304, run `ulimit -Sl 98304` in the same shell and retry. If it is lower and your login uses `pam_limits`, an administrator can add this line to `/etc/security/limits.d/90-password-manager.conf`. Replace `YOUR_LOGIN` with your username, then log out and back in. See [limits.conf](https://www.man7.org/linux/man-pages/man5/limits.conf.5.html).

```
YOUR_LOGIN - memlock 98304
```

</details>

<details>
<summary><b>Clipboard managers</b></summary>

`get` and `generate` mark what they copy with the same secret hint as KeePassXC. CopyQ 17.0.0 skipped both in an isolated default profile. Clipboard managers and custom CopyQ rules that ignore the hint can keep copied passwords after the 30 seconds. See [CopyQ clipboard security](https://copyq.readthedocs.io/en/stable/security.html).

</details>

<details>
<summary><b>Build and test</b></summary>

```
cargo test --locked
./demo.sh
```

For the demo's clipboard steps, paste into an unsaved text field before the 30 seconds are up, or press Ctrl-C to release it early.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)

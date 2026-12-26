# Release notes

## v0.1.2

If the vault directory cannot be created, the command now returns an error instead of crashing.

## v0.1.1

The first public release of password-manager is a Rust learning project for
Linux with local X11. It has not been security-audited.

- Create, list, retrieve, update, and remove entries in a local encrypted vault.
- Change the master passphrase with a fresh Argon2id salt and encryption key.
  Vault updates are encrypted and staged before the atomic replacement.
- Copy stored or generated passwords for up to 30 seconds. Both clipboard
  commands send the same secret hint as KeePassXC. CopyQ 17.0.0 skipped the
  marked copies in an isolated profile. Managers that ignore the hint can
  retain copies.
- Check the Linux locked-memory limit before asking for a master passphrase.
  The CLI explains how to raise the limit when it is too low.

Use the [README](README.md) to install from source and run the disposable
demo with fake data.

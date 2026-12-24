# Vault format and threat model

The Linux CLI stores a single vault in a private directory. The first
`add` asks for a new master passphrase twice. Each subsequent vault command
reads the passphrase from the controlling terminal with echo disabled.

## On disk

| Field | Encoding |
| --- | --- |
| Format identifier | 8 bytes, ASCII `PMVAULT` followed by byte `01` |
| Salt | 16 random bytes, generated at vault creation and on master passphrase changes |
| Nonce | 24 fresh random bytes on every save |
| Body | XChaCha20-Poly1305 ciphertext, then its 16-byte authentication tag |

Argon2id v1.3 derives a 32-byte key with 64 MiB of memory, three passes and one
lane. The entire header is authenticated as associated data. The encrypted
body holds a little-endian u32 entry count, then sorted records with
little-endian u16 label and password lengths followed by their bytes. Labels
use printable ASCII and passwords use UTF-8. The complete file is limited to
1 MiB. An unknown format, malformed data or failed authentication stops the
operation before any entries are used.

A separate lock file serializes commands across replacement of the vault
file. Saving writes a mode-0600 encrypted staging file, syncs it, atomically
renames it over the vault, and syncs the directory. A command killed before
the rename leaves the last committed vault in place. A later save discards
the interrupted staging file while holding the lock.
`update` and `change-master` use this same save path. Older vault copies
remain decryptable with the passphrase in use when they were saved.

## Protection and limits

A stolen vault exposes its format, salt, nonce, size and filesystem metadata.
The passphrase protects labels and passwords, and authentication detects
tampering. An attacker can try passphrase guesses offline or restore an older
valid vault. Use a strong, unique passphrase. There is no recovery key.

The CLI takes no passwords in arguments and writes only ciphertext to vault
files. It disables its own core dumps and requires Linux to lock its process
memory against swap before collecting secrets. It zeroizes the secret buffers
it owns. The bundled libsodium releases its Argon2 workspace with `munmap`
on Linux. Hibernation images, abrupt termination, copies outside the CLI,
malware, and privileged access are outside the guarantee.

`get` and `generate` own the local X11 clipboard for up to 30 seconds and
advertise `x-kde-passwordManagerHint` with the value `secret`. Clipboard
managers that honor it can skip recording the selection. Other applications
can read and retain the data. Expiry releases only this process's selection.
`list` displays labels on the terminal, where they can appear in scrollback.

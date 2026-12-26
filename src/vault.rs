use std::env;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use libsodium_sys::{
    crypto_aead_xchacha20poly1305_ietf_ABYTES, crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
    crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
    crypto_aead_xchacha20poly1305_ietf_decrypt_detached,
    crypto_aead_xchacha20poly1305_ietf_encrypt_detached, crypto_pwhash,
    crypto_pwhash_ALG_ARGON2ID13, crypto_pwhash_SALTBYTES, sodium_init,
};
use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::{Result, random};

const MAGIC: &[u8; 8] = b"PMVAULT\x01";
const SALT_END: usize = MAGIC.len() + crypto_pwhash_SALTBYTES as usize;
const HEADER_LEN: usize = SALT_END + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES as usize;
const TAG_LEN: usize = crypto_aead_xchacha20poly1305_ietf_ABYTES as usize;
const MAX_FILE: usize = 1024 * 1024;
const MAX_BODY: usize = MAX_FILE - HEADER_LEN - TAG_LEN;
pub const MEMORY_BYTES: usize = 64 * 1024 * 1024;
const KEY_LEN: usize = crypto_aead_xchacha20poly1305_ietf_KEYBYTES as usize;
const PRIVATE_OPEN: OFlags = OFlags::NOFOLLOW
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const PRIVATE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);
const VAULT_NAME: &str = "passwords.vault";
const STAGE_NAME: &str = ".vault.pending";
pub const MAX_LABEL: usize = 128;
pub const MAX_PASSWORD: usize = 1024;
pub const MIN_MASTER: usize = 12;
pub const UNLOCK_ERROR: &str = "wrong master passphrase or damaged vault";

pub struct Entry {
    pub label: Zeroizing<Vec<u8>>,
    pub password: Zeroizing<Vec<u8>>,
}

pub fn valid_label(label: &[u8]) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL
        && label.iter().all(|byte| (b' '..=b'~').contains(byte))
        && label.first() != Some(&b' ')
        && label.last() != Some(&b' ')
}

pub fn valid_password(password: &[u8]) -> bool {
    !password.is_empty()
        && password.len() <= MAX_PASSWORD
        && std::str::from_utf8(password).is_ok_and(|text| !text.chars().any(char::is_control))
}

struct Header([u8; HEADER_LEN]);

impl Header {
    fn new() -> Result<Self> {
        let mut bytes = [0; HEADER_LEN];
        bytes[..MAGIC.len()].copy_from_slice(MAGIC);
        random(&mut bytes[MAGIC.len()..SALT_END])?;
        Ok(Self(bytes))
    }

    fn derive_key(&self, master: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0; KEY_LEN]);
        // SAFETY: sodium_init is thread-safe. The slices passed to crypto_pwhash
        // remain live, do not overlap, and satisfy the documented sizes.
        let result = unsafe {
            if sodium_init() < 0 {
                return Err("could not initialize libsodium");
            }
            crypto_pwhash(
                key.as_mut_ptr(),
                KEY_LEN as u64,
                master.as_ptr().cast(),
                master.len() as u64,
                self.0[MAGIC.len()..SALT_END].as_ptr(),
                3,
                MEMORY_BYTES,
                crypto_pwhash_ALG_ARGON2ID13 as libc::c_int,
            )
        };
        if result != 0 {
            return Err("could not derive vault key; check available locked memory");
        }
        Ok(key)
    }

    fn nonce(&self) -> &[u8] {
        &self.0[SALT_END..]
    }
}

pub struct Encrypted {
    header: Header,
    body: Vec<u8>,
    tag: [u8; TAG_LEN],
}

impl Encrypted {
    pub fn unlock(self, master: &[u8]) -> Result<Vault> {
        let key = self.header.derive_key(master)?;
        let mut plaintext = Zeroizing::new(vec![0; self.body.len()]);
        // SAFETY: output and inputs are disjoint and live for the call.
        // The nonce, tag and key have the required fixed sizes.
        let result = unsafe {
            crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
                plaintext.as_mut_ptr(),
                std::ptr::null_mut(),
                self.body.as_ptr(),
                self.body.len() as u64,
                self.tag.as_ptr(),
                self.header.0.as_ptr(),
                HEADER_LEN as u64,
                self.header.nonce().as_ptr(),
                key.as_ptr(),
            )
        };
        if result != 0 {
            return Err(UNLOCK_ERROR);
        }
        let entries = decode(&plaintext)?;
        Ok(Vault {
            header: self.header,
            key,
            entries,
        })
    }
}

pub struct Vault {
    header: Header,
    key: Zeroizing<Vec<u8>>,
    pub entries: Vec<Entry>,
}

impl Vault {
    pub fn new(master: &[u8]) -> Result<Self> {
        let header = Header::new()?;
        let key = header.derive_key(master)?;
        Ok(Self {
            header,
            key,
            entries: Vec::new(),
        })
    }

    pub fn find(&self, label: &[u8]) -> std::result::Result<usize, usize> {
        self.entries
            .binary_search_by(|entry| entry.label.as_slice().cmp(label))
    }

    pub fn change_master(&mut self, master: &[u8]) -> Result<()> {
        let header = Header::new()?;
        let key = header.derive_key(master)?;
        self.header = header;
        self.key = key;
        Ok(())
    }

    fn seal(mut self) -> Result<Encrypted> {
        let plaintext = encode(&self.entries)?;
        random(&mut self.header.0[SALT_END..])?;
        let mut body = vec![0; plaintext.len()];
        let mut tag = [0; TAG_LEN];
        // SAFETY: each output has sufficient capacity, inputs remain live and
        // disjoint, and the optional output tag length and secret nonce are null.
        let result = unsafe {
            crypto_aead_xchacha20poly1305_ietf_encrypt_detached(
                body.as_mut_ptr(),
                tag.as_mut_ptr(),
                std::ptr::null_mut(),
                plaintext.as_ptr(),
                plaintext.len() as u64,
                self.header.0.as_ptr(),
                HEADER_LEN as u64,
                std::ptr::null(),
                self.header.nonce().as_ptr(),
                self.key.as_ptr(),
            )
        };
        if result != 0 {
            return Err("could not encrypt vault");
        }
        Ok(Encrypted {
            header: self.header,
            body,
            tag,
        })
    }
}

fn encode(entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    let len = 4 + entries
        .iter()
        .map(|entry| 4 + entry.label.len() + entry.password.len())
        .sum::<usize>();
    if len > MAX_BODY {
        return Err("vault size limit exceeded");
    }
    // Reserve the entire plaintext allocation up front so it never reallocates.
    let mut body = Zeroizing::new(Vec::with_capacity(len));
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        body.extend_from_slice(&(entry.label.len() as u16).to_le_bytes());
        body.extend_from_slice(&(entry.password.len() as u16).to_le_bytes());
        body.extend_from_slice(&entry.label);
        body.extend_from_slice(&entry.password);
    }
    Ok(body)
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    let (field, rest) = input
        .split_at_checked(len)
        .ok_or("malformed vault entries")?;
    *input = rest;
    Ok(field)
}

fn decode(mut body: &[u8]) -> Result<Vec<Entry>> {
    let count = u32::from_le_bytes(take(&mut body, 4)?.try_into().unwrap()) as usize;
    // Each record needs four length bytes and at least one byte per field.
    if count > body.len() / 6 {
        return Err("malformed vault entries");
    }
    let mut entries: Vec<Entry> = Vec::with_capacity(count);
    for _ in 0..count {
        let label_len = u16::from_le_bytes(take(&mut body, 2)?.try_into().unwrap()) as usize;
        let password_len = u16::from_le_bytes(take(&mut body, 2)?.try_into().unwrap()) as usize;
        let label = take(&mut body, label_len)?;
        let password = take(&mut body, password_len)?;
        if !valid_label(label)
            || !valid_password(password)
            || entries
                .last()
                .is_some_and(|previous| previous.label.as_slice() >= label)
        {
            return Err("malformed vault entries");
        }
        entries.push(Entry {
            label: Zeroizing::new(label.to_vec()),
            password: Zeroizing::new(password.to_vec()),
        });
    }
    if !body.is_empty() {
        return Err("malformed vault entries");
    }
    Ok(entries)
}

pub struct Store {
    #[cfg(test)]
    path: PathBuf,
    directory: File,
    _lock: File,
}

fn private_owner(metadata: &fs::Metadata) -> bool {
    // SAFETY: geteuid takes no arguments and has no failure mode.
    metadata.uid() == unsafe { libc::geteuid() } && metadata.mode() & 0o077 == 0
}

fn private_file(file: &File) -> Result<fs::Metadata> {
    let metadata = file
        .metadata()
        .map_err(|_| "could not inspect vault file")?;
    if !metadata.is_file() || !private_owner(&metadata) || metadata.nlink() != 1 {
        return Err("vault files must be private, singly linked regular files owned by you");
    }
    Ok(metadata)
}

fn create_directory(path: &Path) -> std::io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => File::open(path.parent().unwrap_or(path))?.sync_all(),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = path.parent().ok_or(error)?;
            create_directory(parent)?;
            // One retry only: some filesystems, such as /proc, keep answering
            // NotFound, and calling ourselves again would never end.
            match DirBuilder::new().mode(0o700).create(path) {
                Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => Err(error),
                _ => File::open(parent)?.sync_all(),
            }
        }
        Err(error) => Err(error),
    }
}

impl Store {
    pub fn open(create: bool) -> Result<Self> {
        let path = if let Some(path) = env::var_os("PASSWORD_MANAGER_DIR") {
            PathBuf::from(path)
        } else if let Some(path) =
            env::var_os("XDG_DATA_HOME").filter(|path| Path::new(path).is_absolute())
        {
            PathBuf::from(path).join("password-manager")
        } else {
            PathBuf::from(env::var_os("HOME").ok_or("home directory is unavailable")?)
                .join(".local/share/password-manager")
        };
        Self::at(path, create)
    }

    fn at(path: PathBuf, create: bool) -> Result<Self> {
        if !path.is_absolute() {
            return Err("vault directory must be an absolute path");
        }
        if create {
            create_directory(&path).map_err(|_| "could not create or sync vault directory")?;
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    "vault does not exist; run add first"
                } else {
                    "could not open vault directory"
                }
            })?;
        if !private_owner(
            &directory
                .metadata()
                .map_err(|_| "could not inspect vault directory")?,
        ) {
            return Err("vault directory must be private and owned by you");
        }
        // Keep all vault and lock operations relative to this checked directory.
        let lock = openat(
            &directory,
            "vault.lock",
            PRIVATE_OPEN | OFlags::RDWR | OFlags::CREATE,
            PRIVATE_MODE,
        )
        .map(File::from)
        .map_err(|_| "could not open vault lock")?;
        private_file(&lock)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => "vault is busy; finish the other command and retry",
            TryLockError::Error(_) => "could not lock vault",
        })?;
        Ok(Self {
            #[cfg(test)]
            path,
            directory,
            _lock: lock,
        })
    }

    pub fn read(&self) -> Result<Option<Encrypted>> {
        let mut file = match openat(
            &self.directory,
            VAULT_NAME,
            PRIVATE_OPEN | OFlags::RDONLY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err("could not open vault"),
        };
        let len = private_file(&file)?.len();
        if !(HEADER_LEN as u64 + 4 + TAG_LEN as u64..=MAX_FILE as u64).contains(&len) {
            return Err("invalid vault file size");
        }
        let mut header = Header([0; HEADER_LEN]);
        file.read_exact(&mut header.0)
            .map_err(|_| "could not read vault header")?;
        if &header.0[..MAGIC.len()] != MAGIC {
            return Err("unrecognized vault format");
        }
        let mut body = vec![0; len as usize - HEADER_LEN - TAG_LEN];
        let mut tag = [0; TAG_LEN];
        file.read_exact(&mut body)
            .and_then(|()| file.read_exact(&mut tag))
            .map_err(|_| "could not read vault body")?;
        if file
            .read(&mut [0u8; 1])
            .map_err(|_| "could not read vault")?
            != 0
        {
            return Err("vault size changed while reading");
        }
        Ok(Some(Encrypted { header, body, tag }))
    }

    pub fn save(&self, vault: Vault) -> Result<()> {
        self.stage(vault.seal()?)?;
        renameat(&self.directory, STAGE_NAME, &self.directory, VAULT_NAME)
            .map_err(|_| "could not replace vault")?;
        self.directory
            .sync_all()
            .map_err(|_| "vault replaced but directory sync failed")
    }

    fn stage(&self, sealed: Encrypted) -> Result<()> {
        match unlinkat(&self.directory, STAGE_NAME, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => (),
            Err(_) => return Err("could not remove interrupted staging file"),
        }
        let mut file = openat(
            &self.directory,
            STAGE_NAME,
            PRIVATE_OPEN | OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            PRIVATE_MODE,
        )
        .map(File::from)
        .map_err(|_| "could not create staging file")?;
        file.write_all(&sealed.header.0)
            .and_then(|()| file.write_all(&sealed.body))
            .and_then(|()| file.write_all(&sealed.tag))
            .and_then(|()| file.sync_all())
            .map_err(|_| "could not write or sync encrypted staging file")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};

    const MASTER: &[u8] = b"fake master for test vault";
    const SECRET: &[u8] = "fake test secret café".as_bytes();
    const LABEL: &[u8] = b"fake demo label";
    const NEW_MASTER: &[u8] = b"replacement fake master passphrase";
    const NEW_SECRET: &[u8] = b"replacement fake entry password";

    #[test]
    fn a_directory_that_cannot_be_made_is_an_error() {
        assert!(create_directory(Path::new("/proc/nope/deeper")).is_err());
    }
    const CRASH_OPERATION: &str = "PASSWORD_MANAGER_TEST_CRASH_OPERATION";
    const CRASH_DIR: &str = "PASSWORD_MANAGER_TEST_CRASH_DIR";

    fn entry(label: &[u8]) -> Entry {
        Entry {
            label: Zeroizing::new(label.to_vec()),
            password: Zeroizing::new(SECRET.to_vec()),
        }
    }

    fn fixture() -> (tempfile::TempDir, Store) {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::at(directory.path().join("vault"), true).unwrap();
        let mut vault = Vault::new(MASTER).unwrap();
        vault.entries.push(entry(LABEL));
        store.save(vault).unwrap();
        (directory, store)
    }

    #[test]
    fn round_trip_keeps_plaintext_off_disk_and_rotates_nonce() {
        let (_directory, store) = fixture();
        let path = store.path.join("passwords.vault");
        let original = fs::read(&path).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        for marker in [MASTER, LABEL, SECRET] {
            assert!(!original.windows(marker.len()).any(|part| part == marker));
        }
        let mut vault = store.read().unwrap().unwrap().unlock(MASTER).unwrap();
        assert_eq!(vault.entries[0].label.as_slice(), LABEL);
        assert_eq!(vault.entries[0].password.as_slice(), SECRET);
        vault.entries.clear();
        store.save(vault).unwrap();

        let updated = fs::read(&path).unwrap();
        assert_eq!(original[..SALT_END], updated[..SALT_END]);
        assert_ne!(
            original[SALT_END..HEADER_LEN],
            updated[SALT_END..HEADER_LEN]
        );
        assert!(
            store
                .read()
                .unwrap()
                .unwrap()
                .unlock(MASTER)
                .unwrap()
                .entries
                .is_empty()
        );
    }

    #[test]
    fn wrong_passphrase_and_damage_do_not_modify_vault() {
        let (_directory, store) = fixture();
        let path = store.path.join("passwords.vault");
        let original = fs::read(&path).unwrap();
        assert_eq!(
            store
                .read()
                .unwrap()
                .unwrap()
                .unlock(b"wrong fake master")
                .err(),
            Some(UNLOCK_ERROR)
        );
        assert_eq!(fs::read(&path).unwrap(), original);

        for offset in [MAGIC.len(), SALT_END, HEADER_LEN, original.len() - 1] {
            let mut damaged = original.clone();
            damaged[offset] ^= 1;
            fs::write(&path, &damaged).unwrap();
            assert_eq!(
                store.read().unwrap().unwrap().unlock(MASTER).err(),
                Some(UNLOCK_ERROR)
            );
            assert_eq!(fs::read(&path).unwrap(), damaged);
        }
        fs::write(&path, &original[..HEADER_LEN]).unwrap();
        assert_eq!(store.read().err(), Some("invalid vault file size"));
        assert!(!store.path.join(".vault.pending").exists());
    }

    #[test]
    fn invalid_file_headers_and_oversize_are_rejected_before_unlock() {
        let (_directory, store) = fixture();
        let path = store.path.join(VAULT_NAME);
        let original = fs::read(&path).unwrap();
        for prefix in [b"\xef\xbb\xbf".as_slice(), b"\xff\x00\x80", b"PMVAULT\x02"] {
            let mut invalid = original.clone();
            invalid[..prefix.len()].copy_from_slice(prefix);
            fs::write(&path, &invalid).unwrap();
            assert_eq!(store.read().err(), Some("unrecognized vault format"));
        }
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(MAX_FILE as u64 + 1)
            .unwrap();
        assert_eq!(store.read().err(), Some("invalid vault file size"));
    }

    #[test]
    fn open_vault_stays_with_its_lock_if_the_directory_moves() {
        let (directory, store) = fixture();
        let moved = directory.path().join("moved");
        fs::rename(&store.path, &moved).unwrap();
        let replacement = Store::at(store.path.clone(), true).unwrap();
        let mut vault = store.read().unwrap().unwrap().unlock(MASTER).unwrap();
        vault.entries.clear();
        store.save(vault).unwrap();
        assert!(replacement.read().unwrap().is_none());
        assert!(
            store
                .read()
                .unwrap()
                .unwrap()
                .unlock(MASTER)
                .unwrap()
                .entries
                .is_empty()
        );
        assert!(moved.join(VAULT_NAME).exists());
    }

    #[test]
    fn process_death_before_rename_releases_lock_and_preserves_commit() {
        assert_interrupted_save("add");
    }

    #[test]
    fn interrupted_update_preserves_the_previous_password() {
        assert_interrupted_save("update");
    }

    #[test]
    fn interrupted_change_master_preserves_the_previous_passphrase() {
        assert_interrupted_save("change-master");
    }

    fn mutate(vault: &mut Vault, operation: &str) {
        match operation {
            "add" => vault.entries.push(entry(b"recovered label")),
            "update" => vault.entries[0].password = Zeroizing::new(NEW_SECRET.to_vec()),
            "change-master" => vault.change_master(NEW_MASTER).unwrap(),
            _ => panic!("unknown crash test operation"),
        }
    }

    fn assert_interrupted_save(operation: &str) {
        let (_directory, store) = fixture();
        let path = store.path.clone();
        let original = fs::read(path.join("passwords.vault")).unwrap();
        drop(store);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "vault::tests::crash_worker",
                "--nocapture",
                "--ignored",
            ])
            .env(CRASH_DIR, &path)
            .env(CRASH_OPERATION, operation)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let staged = BufReader::new(stdout)
            .lines()
            .any(|line| line.is_ok_and(|line| line == "staged and synced"));

        let blocked = Store::at(path.clone(), false).err();
        child.kill().unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
        assert!(staged);
        assert_eq!(
            blocked,
            Some("vault is busy; finish the other command and retry")
        );

        let store = Store::at(path.clone(), false).unwrap();
        assert_eq!(fs::read(path.join("passwords.vault")).unwrap(), original);
        let pending = path.join(".vault.pending");
        assert!(pending.exists());
        let mut vault = store.read().unwrap().unwrap().unlock(MASTER).unwrap();
        assert_eq!(vault.entries.len(), 1);
        assert_eq!(vault.entries[0].label.as_slice(), LABEL);
        assert_eq!(vault.entries[0].password.as_slice(), SECRET);
        if operation == "change-master" {
            assert_eq!(
                store.read().unwrap().unwrap().unlock(NEW_MASTER).err(),
                Some(UNLOCK_ERROR)
            );
        }

        mutate(&mut vault, operation);
        store.save(vault).unwrap();
        assert!(!pending.exists());
        let updated = fs::read(path.join("passwords.vault")).unwrap();
        assert_ne!(
            original[SALT_END..HEADER_LEN],
            updated[SALT_END..HEADER_LEN]
        );

        let master = if operation == "change-master" {
            assert_ne!(
                original[MAGIC.len()..SALT_END],
                updated[MAGIC.len()..SALT_END]
            );
            assert_eq!(
                store.read().unwrap().unwrap().unlock(MASTER).err(),
                Some(UNLOCK_ERROR)
            );
            NEW_MASTER
        } else {
            assert_eq!(original[..SALT_END], updated[..SALT_END]);
            MASTER
        };
        let reopened = store.read().unwrap().unwrap().unlock(master).unwrap();
        assert_eq!(reopened.entries[0].label.as_slice(), LABEL);
        assert_eq!(
            reopened.entries.len(),
            if operation == "add" { 2 } else { 1 }
        );
        assert_eq!(
            reopened.entries[0].password.as_slice(),
            if operation == "update" {
                NEW_SECRET
            } else {
                SECRET
            }
        );
    }

    #[test]
    #[ignore = "subprocess worker"]
    fn crash_worker() {
        let Some(path) = std::env::var_os(CRASH_DIR) else {
            return;
        };
        let store = Store::at(path.into(), false).unwrap();
        let mut vault = store.read().unwrap().unwrap().unlock(MASTER).unwrap();
        mutate(&mut vault, &std::env::var(CRASH_OPERATION).unwrap());
        store.stage(vault.seal().unwrap()).unwrap();
        println!("staged and synced");
        std::io::stdout().flush().unwrap();
        // Remain in the save window until the parent kills this process.
        let _ = std::io::stdin().read_exact(&mut [0u8]);
    }

    #[test]
    fn malformed_plaintext_is_rejected() {
        assert!(decode(&[255, 255, 255, 255]).is_err());
        assert!(decode(&[0, 0, 0, 0, 1]).is_err());
        assert!(decode(&[1, 0, 0, 0, 1, 0, 1, 0, b'A', 0xff]).is_err());
        assert!(decode(&[2, 0, 0, 0, 1, 0, 1, 0, b'B', b'1', 1, 0, 1, 0, b'A', b'2']).is_err());
    }
}

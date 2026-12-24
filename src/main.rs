mod clipboard;
mod terminal;
mod vault;

use std::env;
use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use subtle::ConstantTimeEq;
use terminal::Terminal;
use vault::{Entry, MAX_LABEL, MAX_PASSWORD, MIN_MASTER, Store, Vault};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;

const USAGE: &str = "Usage: password-manager add | get | list | rm | update | change-master | generate [length]\n\
Labels and passphrases are entered at the terminal. get and generate copy for 30 seconds.";
const MIN_VAULT_MEMLOCK: libc::rlim_t = (vault::MEMORY_BYTES + 32 * 1024 * 1024) as libc::rlim_t;
const MEMLOCK_HELP: &str = "vault commands require a soft locked-memory limit of at least 96 MiB. \
In Bash, run `ulimit -Hl` to check the hard limit. If it is at least 98304 KiB, run \
`ulimit -Sl 98304` in this shell and retry. If the hard limit is lower, see the README for a \
per-user PAM memlock setting.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("password-manager: {error}");
            ExitCode::FAILURE
        }
    }
}

fn protect_process(needs_vault: bool) -> Result<()> {
    if needs_vault {
        let mut limits = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: limits is writable storage for getrlimit's result.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limits) } != 0 {
            return Err("could not check the locked-memory limit");
        }
        if limits.rlim_cur < MIN_VAULT_MEMLOCK {
            return Err(MEMLOCK_HELP);
        }
    }
    // SAFETY: These Linux calls take integer flags. Failure is handled before
    // reading any secrets; memory stays locked until the process exits.
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("could not disable process dumps");
        }
        if libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) != 0 {
            return Err("could not lock process memory; a larger Linux memlock limit is required");
        }
    }
    Ok(())
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| "operating system randomness is unavailable")
}

fn generate(length: usize) -> Result<Zeroizing<Vec<u8>>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut password = Zeroizing::new(vec![0; length]);
    random(&mut password)?;
    for byte in password.iter_mut() {
        *byte = ALPHABET[usize::from(*byte & 63)];
    }
    Ok(password)
}

fn new_master(tty: &mut Terminal, stopped: &AtomicBool) -> Result<Zeroizing<Vec<u8>>> {
    let master = tty.input(
        b"New master passphrase (at least 12 bytes): ",
        MAX_PASSWORD,
        stopped,
    )?;
    if master.len() < MIN_MASTER || !vault::valid_password(&master) {
        return Err("master passphrase must be valid UTF-8 and at least 12 bytes");
    }
    let confirmation = tty.input(b"Confirm master passphrase: ", MAX_PASSWORD, stopped)?;
    if !bool::from(master.as_slice().ct_eq(confirmation.as_slice())) {
        return Err("master passphrases do not match");
    }
    Ok(master)
}

fn entry_password(tty: &mut Terminal, stopped: &AtomicBool) -> Result<Zeroizing<Vec<u8>>> {
    let password = tty.input(b"Password to store: ", MAX_PASSWORD, stopped)?;
    if !vault::valid_password(&password) {
        return Err("password must be nonempty UTF-8 without control characters");
    }
    Ok(password)
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let argument = args.next();
    let command = argument
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("");
    match command {
        "--help" | "-h" if args.next().is_none() => {
            println!("{USAGE}");
            return Ok(());
        }
        "--version" | "-V" if args.next().is_none() => {
            println!("password-manager {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        "add" | "get" | "list" | "rm" | "update" | "change-master" | "generate" => (),
        _ => return Err(USAGE),
    }
    let length = if command == "generate" {
        match args.next() {
            None => 24,
            Some(value) => value
                .to_str()
                .and_then(|value| value.parse::<usize>().ok())
                .filter(|len| (16..=128).contains(len))
                .ok_or("password length must be between 16 and 128")?,
        }
    } else {
        0
    };
    if args.next().is_some() {
        return Err(USAGE);
    }

    protect_process(command != "generate")?;
    let stopped = Arc::new(AtomicBool::new(false));
    for signal in [
        libc::SIGINT,
        libc::SIGHUP,
        libc::SIGTERM,
        libc::SIGQUIT,
        libc::SIGTSTP,
    ] {
        signal_hook::flag::register(signal, Arc::clone(&stopped))
            .map_err(|_| "could not register signal handler")?;
    }
    let mut tty = Terminal::open()?;
    if command == "generate" {
        return clipboard::copy(&generate(length)?, &mut tty, &stopped);
    }

    let store = Store::open(command == "add")?;
    let existing = store.read()?;
    let mut vault = match existing {
        Some(encrypted) => {
            let master = tty.input(b"Master passphrase: ", MAX_PASSWORD, &stopped)?;
            let mut vault = encrypted.unlock(&master)?;
            if command == "change-master" {
                let replacement = new_master(&mut tty, &stopped)?;
                if bool::from(master.as_slice().ct_eq(replacement.as_slice())) {
                    return Err("new master passphrase must differ from the current one");
                }
                drop(master);
                vault.change_master(&replacement)?;
                drop(replacement);
                cancelled(&stopped)?;
                store.save(vault)?;
                return tty.show(b"Master passphrase changed.\n");
            }
            vault
        }
        None if command == "add" => Vault::new(&new_master(&mut tty, &stopped)?)?,
        None => return Err("vault does not exist; run add first"),
    };

    if command == "list" {
        for entry in &vault.entries {
            tty.show(&entry.label)?;
            tty.show(b"\n")?;
        }
        return Ok(());
    }

    let label = tty.input(b"Label: ", MAX_LABEL, &stopped)?;
    if !vault::valid_label(&label) {
        return Err("label must be 1–128 printable ASCII characters without surrounding spaces");
    }
    let index = vault.find(&label);
    match command {
        "add" => {
            let index = index.err().ok_or("label already exists")?;
            let password = entry_password(&mut tty, &stopped)?;
            vault.entries.insert(index, Entry { label, password });
            store.save(vault)?;
            tty.show(b"Saved.\n")
        }
        "update" => {
            let index = index.map_err(|_| "label not found")?;
            vault.entries[index].password = entry_password(&mut tty, &stopped)?;
            cancelled(&stopped)?;
            store.save(vault)?;
            tty.show(b"Password updated.\n")
        }
        "rm" => {
            let index = index.map_err(|_| "label not found")?;
            drop(vault.entries.remove(index));
            store.save(vault)?;
            tty.show(b"Removed.\n")
        }
        "get" => {
            let index = index.map_err(|_| "label not found")?;
            let Entry { label, password } = vault.entries.remove(index);
            drop(label);
            drop(vault);
            drop(store);
            clipboard::copy(&password, &mut tty, &stopped)
        }
        _ => unreachable!(),
    }
}

fn cancelled(stopped: &AtomicBool) -> Result<()> {
    if stopped.load(Ordering::Relaxed) {
        Err("cancelled")
    } else {
        Ok(())
    }
}

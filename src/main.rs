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

const USAGE: &str = "Usage: password-manager add | get | list | rm | generate [length]\n\
Labels and passphrases are entered at the terminal. get and generate copy for 30 seconds.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("password-manager: {error}");
            ExitCode::FAILURE
        }
    }
}

fn protect_process() -> Result<()> {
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
        "add" | "get" | "list" | "rm" | "generate" => (),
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

    protect_process()?;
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
            encrypted.unlock(&master)?
        }
        None if command == "add" => {
            let master = tty.input(
                b"New master passphrase (at least 12 bytes): ",
                MAX_PASSWORD,
                &stopped,
            )?;
            if master.len() < MIN_MASTER || !vault::valid_password(&master) {
                return Err("master passphrase must be valid UTF-8 and at least 12 bytes");
            }
            let confirmation = tty.input(b"Confirm master passphrase: ", MAX_PASSWORD, &stopped)?;
            if !bool::from(master.as_slice().ct_eq(confirmation.as_slice())) {
                return Err("master passphrases do not match");
            }
            drop(confirmation);
            Vault::new(&master)?
        }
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
            let password = tty.input(b"Password to store: ", MAX_PASSWORD, &stopped)?;
            if !vault::valid_password(&password) {
                return Err("password must be nonempty UTF-8 without control characters");
            }
            vault.entries.insert(index, Entry { label, password });
            store.save(vault)?;
            tty.show(b"Saved.\n")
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

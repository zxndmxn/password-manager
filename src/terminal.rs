use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::AtomicBool;

use zeroize::{Zeroize, Zeroizing};

use crate::{Result, cancelled};

pub struct Terminal(File);

impl Terminal {
    pub fn open() -> Result<Self> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map(Self)
            .map_err(|_| "a controlling terminal is required")
    }

    pub fn show(&mut self, bytes: &[u8]) -> Result<()> {
        self.0
            .write_all(bytes)
            .map_err(|_| "could not write to terminal")
    }

    pub fn input(
        &mut self,
        prompt: &[u8],
        max: usize,
        stopped: &AtomicBool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut buffer = Zeroizing::new(Vec::with_capacity(max));
        // Change terminal mode before displaying the prompt.
        let mut mode = InputMode::new(self.0.as_raw_fd())?;
        self.show(prompt)?;
        let result = self.read_hidden(&mut buffer, max, stopped);
        mode.restore()?;
        self.show(b"\n")?;
        result?;
        Ok(buffer)
    }

    fn read_hidden(
        &mut self,
        buffer: &mut Vec<u8>,
        max: usize,
        stopped: &AtomicBool,
    ) -> Result<()> {
        let mut byte = Zeroizing::new([0u8]);
        let mut overflow = 0usize;
        let mut invalid = false;
        loop {
            cancelled(stopped)?;
            match self.0.read(byte.as_mut()) {
                Ok(0) => continue, // Termios read timeout.
                Ok(_) => (),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("could not read terminal input"),
            }
            match byte[0] {
                b'\n' | b'\r' if overflow != 0 => return Err("terminal input is too long"),
                b'\n' | b'\r' if invalid => {
                    return Err("terminal input contains a control character");
                }
                b'\n' | b'\r' => return Ok(()),
                3 | 4 => return Err("input cancelled"),
                8 | 127 if overflow != 0 => overflow -= 1,
                8 | 127 => erase_last_character(buffer),
                0..=31 => invalid = true,
                _ if buffer.len() == max => overflow = overflow.saturating_add(1),
                _ => buffer.push(byte[0]),
            }
        }
    }
}

fn erase_last_character(buffer: &mut Vec<u8>) {
    // UTF-8 continuation bytes belong to the character being erased.
    while let Some(last) = buffer.last_mut() {
        let continuation = *last & 0xc0 == 0x80;
        last.zeroize();
        buffer.truncate(buffer.len() - 1);
        if !continuation {
            break;
        }
    }
}

struct InputMode {
    fd: RawFd,
    original: Option<libc::termios>,
}

impl InputMode {
    fn new(fd: RawFd) -> Result<Self> {
        let mut original = MaybeUninit::uninit();
        // SAFETY: tcgetattr initializes the termios on success. The fd stays open
        // for the lifetime of this guard in Terminal::input.
        let original = unsafe {
            if libc::tcgetattr(fd, original.as_mut_ptr()) != 0 {
                return Err("could not read terminal settings");
            }
            original.assume_init()
        };
        let mut hidden = original;
        hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG | libc::IEXTEN);
        hidden.c_iflag &= !(libc::IXON | libc::IXOFF | libc::ISTRIP | libc::INLCR | libc::IGNCR);
        hidden.c_iflag |= libc::ICRNL;
        hidden.c_cc[libc::VMIN] = 0;
        hidden.c_cc[libc::VTIME] = 1;
        // SAFETY: fd and initialized termios are valid for the call.
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
            return Err("could not turn off terminal echo");
        }
        Ok(Self {
            fd,
            original: Some(original),
        })
    }

    fn restore(&mut self) -> Result<()> {
        let Some(original) = &self.original else {
            return Ok(());
        };
        // SAFETY: fd and original termios are valid for the call.
        if unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, original) } != 0 {
            return Err("could not restore terminal settings");
        }
        self.original = None;
        Ok(())
    }
}

impl Drop for InputMode {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

use std::env;
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::{Duration, Instant};

use x11rb::connection::Connection;
use x11rb::protocol::Event;
use x11rb::protocol::xproto::{
    Atom, AtomEnum, ConnectionExt, CreateWindowAux, EventMask, PropMode, SELECTION_NOTIFY_EVENT,
    SelectionNotifyEvent, SelectionRequestEvent, Timestamp, Window, WindowClass,
};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{COPY_DEPTH_FROM_PARENT, CURRENT_TIME, NONE};

use crate::terminal::Terminal;
use crate::{Result, cancelled};

const TTL: Duration = Duration::from_secs(30);
const X11_ERROR: &str = "could not use the local X11 clipboard";

struct Selection {
    connection: RustConnection,
    window: Window,
    clipboard: Atom,
    targets: Atom,
    timestamp: Atom,
    utf8: Atom,
    secret_hint: Atom,
    acquired: Timestamp,
}

impl Selection {
    fn claim() -> Result<Self> {
        let display = env::var("DISPLAY").map_err(|_| X11_ERROR)?;
        // Accept only the local Unix-display syntax, including an optional screen.
        if !display.strip_prefix(':').is_some_and(|suffix| {
            let (number, screen) = suffix.split_once('.').unwrap_or((suffix, "0"));
            number.parse::<u16>().is_ok()
                && screen.parse::<u16>().is_ok()
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'.')
        }) {
            return Err(X11_ERROR);
        }
        let unix_display = format!("unix/{display}");
        let (connection, screen) = x11rb::connect(Some(&unix_display)).map_err(|_| X11_ERROR)?;
        let root = connection.setup().roots[screen].root;
        let atom = |name: &[u8]| -> Result<Atom> {
            Ok(connection
                .intern_atom(false, name)
                .map_err(|_| X11_ERROR)?
                .reply()
                .map_err(|_| X11_ERROR)?
                .atom)
        };
        let clipboard = atom(b"CLIPBOARD")?;
        let targets = atom(b"TARGETS")?;
        let timestamp = atom(b"TIMESTAMP")?;
        let utf8 = atom(b"UTF8_STRING")?;
        let secret_hint = atom(b"x-kde-passwordManagerHint")?;
        let window = connection.generate_id().map_err(|_| X11_ERROR)?;
        connection
            .create_window(
                COPY_DEPTH_FROM_PARENT,
                window,
                root,
                0,
                0,
                1,
                1,
                0,
                WindowClass::INPUT_ONLY,
                0,
                &CreateWindowAux::new().event_mask(EventMask::PROPERTY_CHANGE),
            )
            .map_err(|_| X11_ERROR)?
            .check()
            .map_err(|_| X11_ERROR)?;
        // Generate a property event to obtain an X server timestamp for this claim.
        connection
            .change_property8(
                PropMode::REPLACE,
                window,
                timestamp,
                AtomEnum::INTEGER,
                &[0],
            )
            .map_err(|_| X11_ERROR)?
            .check()
            .map_err(|_| X11_ERROR)?;
        let acquired = loop {
            if let Event::PropertyNotify(event) =
                connection.wait_for_event().map_err(|_| X11_ERROR)?
                && event.window == window
                && event.atom == timestamp
            {
                break event.time;
            }
        };
        connection
            .set_selection_owner(window, clipboard, acquired)
            .map_err(|_| X11_ERROR)?
            .check()
            .map_err(|_| X11_ERROR)?;
        if connection
            .get_selection_owner(clipboard)
            .map_err(|_| X11_ERROR)?
            .reply()
            .map_err(|_| X11_ERROR)?
            .owner
            != window
        {
            return Err(X11_ERROR);
        }
        Ok(Self {
            connection,
            window,
            clipboard,
            targets,
            timestamp,
            utf8,
            secret_hint,
            acquired,
        })
    }

    fn serve(&self, request: SelectionRequestEvent, password: &[u8]) -> Result<()> {
        let property = if request.property == NONE {
            request.target
        } else {
            request.property
        };
        let valid = request.selection == self.clipboard
            && request.owner == self.window
            && (request.time == CURRENT_TIME
                || request.time.wrapping_sub(self.acquired) as i32 >= 0);
        let response = if !valid {
            None
        } else if request.target == self.utf8
            || (request.target == u32::from(AtomEnum::STRING) && password.is_ascii())
        {
            Some(self.connection.change_property8(
                PropMode::REPLACE,
                request.requestor,
                property,
                request.target,
                password,
            ))
        } else if request.target == self.targets {
            let mut supported = vec![self.targets, self.timestamp, self.utf8, self.secret_hint];
            if password.is_ascii() {
                supported.push(AtomEnum::STRING.into());
            }
            Some(self.connection.change_property32(
                PropMode::REPLACE,
                request.requestor,
                property,
                AtomEnum::ATOM,
                &supported,
            ))
        } else if request.target == self.secret_hint {
            Some(self.connection.change_property8(
                PropMode::REPLACE,
                request.requestor,
                property,
                self.secret_hint,
                b"secret",
            ))
        } else if request.target == self.timestamp {
            Some(self.connection.change_property32(
                PropMode::REPLACE,
                request.requestor,
                property,
                AtomEnum::INTEGER,
                &[self.acquired],
            ))
        } else {
            None
        };
        let written = match response {
            Some(cookie) => cookie.map_err(|_| X11_ERROR)?.check().is_ok(),
            None => false,
        };
        let notify = SelectionNotifyEvent {
            response_type: SELECTION_NOTIFY_EVENT,
            sequence: 0,
            time: request.time,
            requestor: request.requestor,
            selection: request.selection,
            target: request.target,
            property: if written { property } else { NONE },
        };
        self.connection
            .send_event(false, request.requestor, EventMask::NO_EVENT, notify)
            .map_err(|_| X11_ERROR)?
            .ignore_error();
        self.connection.flush().map_err(|_| X11_ERROR)
    }
}

pub fn copy(password: &[u8], tty: &mut Terminal, stopped: &AtomicBool) -> Result<()> {
    cancelled(stopped)?;
    let selection = Selection::claim()?;
    let expires = Instant::now() + TTL;
    tty.show(b"Copied for up to 30 seconds. Press Ctrl-C to clear early.\n")?;
    tty.show(
        b"Marked secret. CopyQ and other clipboard managers can retain it if they ignore the hint.\n",
    )?;
    while Instant::now() < expires && cancelled(stopped).is_ok() {
        match selection
            .connection
            .poll_for_event()
            .map_err(|_| X11_ERROR)?
        {
            Some(Event::SelectionRequest(request)) => selection.serve(request, password)?,
            Some(Event::SelectionClear(event)) if event.selection == selection.clipboard => break,
            Some(_) => (),
            None => thread::sleep(Duration::from_millis(25)),
        }
    }
    // The window and its selection disappear when this connection closes.
    drop(selection);
    tty.show(b"Clipboard released.\n")
}

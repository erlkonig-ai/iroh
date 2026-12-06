//! Saved contacts: where this node last reached a peer directly.
//!
//! A node records a contact only after its own authenticated direct dial
//! reached the peer, never from a referral or an invite. The default store is
//! a plain append-only text file, one line per reach:
//!
//! ```text
//! <handle hex> <unix seconds> <ip:port>
//! ```
//!
//! On load the freshest line per handle wins. The age limit is applied by
//! [`MeshLookup`](crate::MeshLookup), the same limit on reload and at lookup.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::EndpointId;
use tracing::warn;

use crate::hex;

/// A peer and where it was last reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    /// The peer's handle.
    pub id: EndpointId,
    /// Where it was reached, at that time.
    pub addr: SocketAddr,
    /// When it was reached (second precision).
    pub observed: SystemTime,
}

/// One authenticated direct dial that reached a peer.
pub type Reached = Contact;

/// Where a node keeps its contacts.
pub trait ContactStore: fmt::Debug + Send + Sync + 'static {
    /// Every contact, freshest per handle.
    fn load(&self) -> Vec<Contact>;
    /// Keep one authenticated direct reach.
    fn record(&self, reached: Reached);
}

/// A store that keeps nothing: a node with no memory across restarts.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoContacts;

impl ContactStore for NoContacts {
    fn load(&self) -> Vec<Contact> {
        Vec::new()
    }

    fn record(&self, _reached: Reached) {}
}

/// The default store: an append-only text file.
#[derive(Debug)]
pub struct FileContactStore {
    path: PathBuf,
    append: Mutex<()>,
}

impl FileContactStore {
    /// A store at `path`; the file is created at the first record.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            append: Mutex::new(()),
        }
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// One line of the file, or `None` for a malformed line.
pub fn parse_line(line: &str) -> Option<Contact> {
    let mut fields = line.split(' ');
    let id = hex::decode_id(fields.next()?)?;
    let secs: u64 = fields.next()?.parse().ok()?;
    let addr: SocketAddr = fields.next()?.parse().ok()?;
    if fields.next().is_some() {
        return None;
    }
    Some(Contact {
        id,
        addr,
        observed: UNIX_EPOCH + Duration::from_secs(secs),
    })
}

/// The line for one contact.
pub fn format_line(contact: &Contact) -> String {
    let secs = contact
        .observed
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!(
        "{} {} {}",
        hex::encode(contact.id.as_bytes()),
        secs,
        contact.addr
    )
}

/// The freshest contact per handle among `contacts`, in first-seen order. A
/// later line at the same second wins.
pub fn freshest(contacts: impl IntoIterator<Item = Contact>) -> Vec<Contact> {
    let mut out: Vec<Contact> = Vec::new();
    for contact in contacts {
        match out.iter_mut().find(|c| c.id == contact.id) {
            Some(known) if contact.observed >= known.observed => *known = contact,
            Some(_) => {}
            None => out.push(contact),
        }
    }
    out
}

impl ContactStore for FileContactStore {
    fn load(&self) -> Vec<Contact> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
            Err(e) => {
                warn!(path = %self.path.display(), "contacts unreadable: {e}");
                return Vec::new();
            }
        };
        let mut malformed = 0usize;
        let parsed = text.lines().filter(|l| !l.is_empty()).filter_map(|line| {
            let contact = parse_line(line);
            malformed += contact.is_none() as usize;
            contact
        });
        let contacts = freshest(parsed.collect::<Vec<_>>());
        if malformed > 0 {
            warn!(path = %self.path.display(), malformed, "skipped malformed contact lines");
        }
        contacts
    }

    fn record(&self, reached: Reached) {
        let _guard = self.append.lock().expect("contact file lock");
        let line = format_line(&reached) + "\n";
        let written = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if let Err(e) = written {
            warn!(path = %self.path.display(), "contact not recorded: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contact(byte: u8, secs: u64, addr: &str) -> Contact {
        Contact {
            id: EndpointId::from_raw([byte; 32]),
            addr: addr.parse().unwrap(),
            observed: UNIX_EPOCH + Duration::from_secs(secs),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("iroh-mesh-contacts-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("contacts");
        let _ = std::fs::remove_file(&path);
        path
    }

    #[test]
    fn a_line_round_trips() {
        let c = contact(0xab, 1_765_000_000, "[2606:4700::1111]:443");
        let line = format_line(&c);
        assert_eq!(
            line,
            format!("{} 1765000000 [2606:4700::1111]:443", "ab".repeat(32))
        );
        assert_eq!(parse_line(&line), Some(c));
    }

    #[test]
    fn malformed_lines_are_refused() {
        let good = format_line(&contact(1, 5, "8.8.8.8:1"));
        for bad in [
            "",
            "zz 5 8.8.8.8:1",
            &good.replace(" 5 ", " x "),
            &good.replace("8.8.8.8:1", "8.8.8.8"),
            &format!("{good} extra"),
            &good[2..],
        ] {
            assert_eq!(parse_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_file_is_append_only_and_the_freshest_line_per_handle_wins() {
        let path = scratch("freshest");
        let store = FileContactStore::new(&path);
        assert!(store.load().is_empty(), "a missing file is no contacts");
        store.record(contact(1, 10, "8.8.8.8:1"));
        store.record(contact(2, 10, "8.8.8.8:2"));
        store.record(contact(1, 30, "8.8.8.8:3"));
        store.record(contact(1, 20, "8.8.8.8:4"));
        let lines = std::fs::read_to_string(&path).unwrap().lines().count();
        assert_eq!(lines, 4, "every reach is a line");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"not a contact\n")
            .unwrap();
        assert_eq!(
            store.load(),
            vec![contact(1, 30, "8.8.8.8:3"), contact(2, 10, "8.8.8.8:2")]
        );
    }
}

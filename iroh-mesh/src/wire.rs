//! The `/iroh-mesh/peers/1` wire: one fixed-width request, one response, EOF.
//!
//! Each exchange runs on its own bidirectional stream. The requester writes a
//! [`REQUEST_LEN`]-byte request and finishes its side; the responder writes
//! one response and finishes its side. Both readers read to the end of the
//! stream with a size limit and accept only a body of exactly the stated
//! length, so a v1 reader rejects trailing bytes instead of ignoring them.
//!
//! Request: `op: u8`, `target: [u8; 32]` (all zero for INTRODUCE).
//!
//! Response: `op: u8` (the request's), `status: u8`, `count: u8`, then
//! `count` entries of [`ENTRY_LEN`] bytes:
//! `id: [u8; 32]`, `remaining_ms: u32` (big-endian), `addr_count: u8`
//! (1 to 4), then four address slots of [`ADDR_SLOT_LEN`] bytes:
//! `family: u8` (4 or 6; 0 for an unused slot), `ip: [u8; 16]` (an IPv4
//! address in the first four bytes, the rest zero), `port: u16` (big-endian).
//! Unused slots are all zero.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::{MAX_ADDRS, MAX_LIFETIME};

/// INTRODUCE: "dial me back at the address you observe, and keep me".
pub const OP_INTRODUCE: u8 = 0x01;
/// FIND_PEERS: "the verified peers you hold nearest this target".
pub const OP_FIND_PEERS: u8 = 0x02;

/// Bytes in a request.
pub const REQUEST_LEN: usize = 1 + 32;
/// Bytes in one address slot.
pub const ADDR_SLOT_LEN: usize = 1 + 16 + 2;
/// Bytes in one response entry.
pub const ENTRY_LEN: usize = 32 + 4 + 1 + MAX_ADDRS * ADDR_SLOT_LEN;
/// Bytes in a response header.
pub const HEADER_LEN: usize = 3;
/// Entries one response carries, at most.
pub const MAX_ENTRIES: usize = 20;
/// Bytes in the largest response.
pub const MAX_RESPONSE_LEN: usize = HEADER_LEN + MAX_ENTRIES * ENTRY_LEN;

/// A request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Ask the responder to dial back the observed address and keep it.
    Introduce,
    /// Ask for the responder's verified peers nearest a target.
    FindPeers([u8; 32]),
}

impl Request {
    /// The request's operation byte.
    pub fn op(&self) -> u8 {
        match self {
            Request::Introduce => OP_INTRODUCE,
            Request::FindPeers(_) => OP_FIND_PEERS,
        }
    }

    /// The request's bytes.
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        out[0] = self.op();
        if let Request::FindPeers(target) = self {
            out[1..].copy_from_slice(target);
        }
        out
    }

    /// A whole request stream body.
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        if body.len() != REQUEST_LEN {
            return Err(WireError::Length);
        }
        let mut target = [0u8; 32];
        target.copy_from_slice(&body[1..]);
        match body[0] {
            OP_INTRODUCE if target == [0u8; 32] => Ok(Request::Introduce),
            OP_INTRODUCE => Err(WireError::Padding),
            OP_FIND_PEERS => Ok(Request::FindPeers(target)),
            _ => Err(WireError::Op),
        }
    }
}

/// A response status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Answered. For INTRODUCE: the dial-back reached the requester, which is
    /// now verified; the one entry is the requester as kept.
    Ok = 0,
    /// This node does not accept introductions.
    NotOffered = 1,
    /// The requester's observed address is out of this node's scope.
    Ineligible = 2,
    /// The requester was dialled back too recently.
    Cooldown = 3,
    /// A dial-back for the requester is in flight, or the global cap is reached.
    Busy = 4,
    /// The dial-back did not reach the requester at its observed address.
    DialBackFailed = 5,
}

impl Status {
    fn from_byte(byte: u8) -> Result<Self, WireError> {
        Ok(match byte {
            0 => Status::Ok,
            1 => Status::NotOffered,
            2 => Status::Ineligible,
            3 => Status::Cooldown,
            4 => Status::Busy,
            5 => Status::DialBackFailed,
            _ => return Err(WireError::Status),
        })
    }
}

/// A verified peer as one node hands it on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The peer's handle.
    pub id: [u8; 32],
    /// How long the responder's verification still holds, from the moment it
    /// answered. Millisecond precision.
    pub remaining: Duration,
    /// The peer's direct addresses, 1 to [`MAX_ADDRS`].
    pub addrs: Vec<SocketAddr>,
}

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The request's operation byte.
    pub op: u8,
    /// The outcome.
    pub status: Status,
    /// Verified peers.
    pub entries: Vec<Entry>,
}

impl Response {
    /// The response's bytes.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(WireError::Count);
        }
        let mut out = Vec::with_capacity(HEADER_LEN + self.entries.len() * ENTRY_LEN);
        out.push(self.op);
        out.push(self.status as u8);
        out.push(self.entries.len() as u8);
        for entry in &self.entries {
            if entry.addrs.is_empty() || entry.addrs.len() > MAX_ADDRS {
                return Err(WireError::AddrCount);
            }
            if entry.remaining > MAX_LIFETIME {
                return Err(WireError::Lifetime);
            }
            out.extend_from_slice(&entry.id);
            out.extend_from_slice(&(entry.remaining.as_millis() as u32).to_be_bytes());
            out.push(entry.addrs.len() as u8);
            for slot in 0..MAX_ADDRS {
                out.extend_from_slice(&encode_addr_slot(entry.addrs.get(slot))?);
            }
        }
        Ok(out)
    }

    /// A whole response stream body.
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        if body.len() < HEADER_LEN {
            return Err(WireError::Length);
        }
        let op = body[0];
        if op != OP_INTRODUCE && op != OP_FIND_PEERS {
            return Err(WireError::Op);
        }
        let status = Status::from_byte(body[1])?;
        let count = body[2] as usize;
        if count > MAX_ENTRIES {
            return Err(WireError::Count);
        }
        if body.len() != HEADER_LEN + count * ENTRY_LEN {
            return Err(WireError::Length);
        }
        let mut entries = Vec::with_capacity(count);
        for chunk in body[HEADER_LEN..].chunks_exact(ENTRY_LEN) {
            let mut id = [0u8; 32];
            id.copy_from_slice(&chunk[..32]);
            let millis = u32::from_be_bytes(chunk[32..36].try_into().expect("four bytes"));
            let remaining = Duration::from_millis(millis as u64);
            if remaining > MAX_LIFETIME {
                return Err(WireError::Lifetime);
            }
            let addr_count = chunk[36] as usize;
            if addr_count == 0 || addr_count > MAX_ADDRS {
                return Err(WireError::AddrCount);
            }
            let mut addrs = Vec::with_capacity(addr_count);
            for (slot, bytes) in chunk[37..].chunks_exact(ADDR_SLOT_LEN).enumerate() {
                if slot >= addr_count {
                    if bytes.iter().any(|b| *b != 0) {
                        return Err(WireError::Padding);
                    }
                    continue;
                }
                addrs.push(decode_addr_slot(bytes)?.ok_or(WireError::Port)?);
            }
            entries.push(Entry {
                id,
                remaining,
                addrs,
            });
        }
        if status != Status::Ok && !entries.is_empty() {
            return Err(WireError::Count);
        }
        Ok(Response {
            op,
            status,
            entries,
        })
    }
}

/// One address slot's bytes; an unused slot (`None`) is all zero.
pub(crate) fn encode_addr_slot(
    addr: Option<&SocketAddr>,
) -> Result<[u8; ADDR_SLOT_LEN], WireError> {
    let mut bytes = [0u8; ADDR_SLOT_LEN];
    let Some(addr) = addr else {
        return Ok(bytes);
    };
    if addr.port() == 0 {
        return Err(WireError::Port);
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            bytes[0] = 4;
            bytes[1..5].copy_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            bytes[0] = 6;
            bytes[1..17].copy_from_slice(&v6.octets());
        }
    }
    bytes[17..].copy_from_slice(&addr.port().to_be_bytes());
    Ok(bytes)
}

/// One address slot: `None` for an all-zero (unused) slot. Any other slot
/// must hold a nonzero port and family 4 (with zero padding) or 6.
pub(crate) fn decode_addr_slot(bytes: &[u8]) -> Result<Option<SocketAddr>, WireError> {
    if bytes.len() != ADDR_SLOT_LEN {
        return Err(WireError::Length);
    }
    if bytes.iter().all(|b| *b == 0) {
        return Ok(None);
    }
    let port = u16::from_be_bytes([bytes[17], bytes[18]]);
    if port == 0 {
        return Err(WireError::Port);
    }
    let ip = match bytes[0] {
        4 => {
            if bytes[5..17].iter().any(|b| *b != 0) {
                return Err(WireError::Padding);
            }
            IpAddr::V4(Ipv4Addr::new(bytes[1], bytes[2], bytes[3], bytes[4]))
        }
        6 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[1..17]);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err(WireError::Family),
    };
    Ok(Some(SocketAddr::new(ip, port)))
}

/// A malformed request or response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The body is not exactly the length its header states.
    Length,
    /// Unknown operation.
    Op,
    /// Unknown status.
    Status,
    /// Too many entries, or entries on a refusal.
    Count,
    /// An entry with no address or more than four.
    AddrCount,
    /// An address family other than 4 or 6.
    Family,
    /// Nonzero bytes where the format has zeros.
    Padding,
    /// An address with port zero.
    Port,
    /// A remaining lifetime beyond the longest a verification holds.
    Lifetime,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            WireError::Length => "wrong length",
            WireError::Op => "unknown operation",
            WireError::Status => "unknown status",
            WireError::Count => "bad entry count",
            WireError::AddrCount => "bad address count",
            WireError::Family => "bad address family",
            WireError::Padding => "nonzero padding",
            WireError::Port => "port zero",
            WireError::Lifetime => "lifetime too long",
        };
        write!(f, "malformed iroh-mesh frame: {what}")
    }
}

impl std::error::Error for WireError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn entry(byte: u8, addrs: &[&str]) -> Entry {
        Entry {
            id: [byte; 32],
            remaining: Duration::from_millis(123_456),
            addrs: addrs.iter().map(|a| at(a)).collect(),
        }
    }

    #[test]
    fn requests_round_trip_at_fixed_width() {
        for request in [Request::Introduce, Request::FindPeers([7; 32])] {
            let bytes = request.encode();
            assert_eq!(bytes.len(), REQUEST_LEN);
            assert_eq!(Request::decode(&bytes), Ok(request));
        }
        assert_eq!(
            Request::Introduce.encode(),
            [&[OP_INTRODUCE][..], &[0; 32]].concat()[..]
        );
    }

    #[test]
    fn a_request_with_trailing_or_missing_bytes_or_unknown_op_is_refused() {
        let bytes = Request::FindPeers([7; 32]).encode();
        assert_eq!(
            Request::decode(&[&bytes[..], &[0]].concat()),
            Err(WireError::Length)
        );
        assert_eq!(Request::decode(&bytes[..32]), Err(WireError::Length));
        let mut unknown = bytes;
        unknown[0] = 0x10;
        assert_eq!(Request::decode(&unknown), Err(WireError::Op));
        let mut introduce = bytes;
        introduce[0] = OP_INTRODUCE;
        assert_eq!(Request::decode(&introduce), Err(WireError::Padding));
    }

    #[test]
    fn responses_round_trip_with_both_families_and_fixed_width_entries() {
        let response = Response {
            op: OP_FIND_PEERS,
            status: Status::Ok,
            entries: vec![
                entry(1, &["8.8.8.8:1"]),
                entry(
                    2,
                    &[
                        "8.8.8.8:2",
                        "[2606:4700::1111]:443",
                        "127.0.0.1:9",
                        "[::1]:9",
                    ],
                ),
            ],
        };
        let bytes = response.encode().unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 2 * ENTRY_LEN);
        assert_eq!(Response::decode(&bytes), Ok(response));
    }

    #[test]
    fn a_refusal_carries_no_entries() {
        let refusal = Response {
            op: OP_INTRODUCE,
            status: Status::Cooldown,
            entries: vec![],
        };
        let bytes = refusal.encode().unwrap();
        assert_eq!(bytes, [OP_INTRODUCE, 3, 0]);
        assert_eq!(Response::decode(&bytes), Ok(refusal));
        let mut with_entry = Response {
            op: OP_INTRODUCE,
            status: Status::Ok,
            entries: vec![entry(1, &["8.8.8.8:1"])],
        }
        .encode()
        .unwrap();
        with_entry[1] = Status::Busy as u8;
        assert_eq!(Response::decode(&with_entry), Err(WireError::Count));
    }

    #[test]
    fn a_malformed_response_is_refused_whole() {
        let good = Response {
            op: OP_FIND_PEERS,
            status: Status::Ok,
            entries: vec![entry(1, &["8.8.8.8:1"])],
        }
        .encode()
        .unwrap();
        let addr0 = HEADER_LEN + 37;
        let cases: Vec<(Vec<u8>, WireError)> = vec![
            ([&good[..], &[0]].concat(), WireError::Length),
            (good[..good.len() - 1].to_vec(), WireError::Length),
            (vec![OP_FIND_PEERS, 0], WireError::Length),
            (
                {
                    let mut b = good.clone();
                    b[0] = 9;
                    b
                },
                WireError::Op,
            ),
            (
                {
                    let mut b = good.clone();
                    b[1] = 6;
                    b
                },
                WireError::Status,
            ),
            (
                {
                    let mut b = good.clone();
                    b[2] = 21;
                    b
                },
                WireError::Count,
            ),
            (
                {
                    let mut b = good.clone();
                    b[HEADER_LEN + 36] = 0;
                    b
                },
                WireError::AddrCount,
            ),
            (
                {
                    let mut b = good.clone();
                    b[HEADER_LEN + 36] = 5;
                    b
                },
                WireError::AddrCount,
            ),
            (
                {
                    let mut b = good.clone();
                    b[addr0] = 5;
                    b
                },
                WireError::Family,
            ),
            (
                {
                    let mut b = good.clone();
                    b[addr0 + 9] = 1;
                    b
                },
                WireError::Padding,
            ),
            (
                {
                    let mut b = good.clone();
                    b[addr0 + ADDR_SLOT_LEN + 3] = 1;
                    b
                },
                WireError::Padding,
            ),
            (
                {
                    let mut b = good.clone();
                    b[addr0 + 17] = 0;
                    b[addr0 + 18] = 0;
                    b
                },
                WireError::Port,
            ),
            (
                {
                    let mut b = good.clone();
                    let too_long = (MAX_LIFETIME.as_millis() as u32 + 1).to_be_bytes();
                    b[HEADER_LEN + 32..HEADER_LEN + 36].copy_from_slice(&too_long);
                    b
                },
                WireError::Lifetime,
            ),
        ];
        for (bytes, expected) in cases {
            assert_eq!(Response::decode(&bytes), Err(expected), "{bytes:?}");
        }
    }

    #[test]
    fn the_encoder_refuses_what_the_decoder_would() {
        let mut response = Response {
            op: OP_FIND_PEERS,
            status: Status::Ok,
            entries: vec![entry(1, &[])],
        };
        assert_eq!(response.encode(), Err(WireError::AddrCount));
        response.entries = vec![entry(1, &["8.8.8.8:1"]); MAX_ENTRIES + 1];
        assert_eq!(response.encode(), Err(WireError::Count));
        response.entries = vec![entry(1, &["8.8.8.8:0"])];
        assert_eq!(response.encode(), Err(WireError::Port));
        response.entries = vec![Entry {
            remaining: MAX_LIFETIME + Duration::from_millis(1),
            ..entry(1, &["8.8.8.8:1"])
        }];
        assert_eq!(response.encode(), Err(WireError::Lifetime));
        response.entries = vec![entry(1, &["8.8.8.8:1"]); MAX_ENTRIES];
        assert_eq!(response.encode().unwrap().len(), MAX_RESPONSE_LEN);
    }
}

//! Invite hints: `<handle hex>@<ip:port>[,<ip:port>...]`.
//!
//! An invite names a peer and where to try it. It authorizes nothing: the
//! dial authenticates the handle, and the addresses are pinned only as dial
//! candidates.

use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use iroh::EndpointId;

use crate::{MAX_ADDRS, hex};

/// A peer handle and its direct addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    /// The peer's handle.
    pub id: EndpointId,
    /// 1 to [`MAX_ADDRS`] distinct addresses.
    pub addrs: Vec<SocketAddr>,
}

/// An invite that does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InviteError(&'static str);

impl fmt::Display for InviteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid invite: {}", self.0)
    }
}

impl std::error::Error for InviteError {}

impl FromStr for Invite {
    type Err = InviteError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (id, addrs) = text.trim().split_once('@').ok_or(InviteError("no '@'"))?;
        let id = hex::decode_id(id).ok_or(InviteError("handle is not 64 hex digits"))?;
        let mut list = Vec::new();
        for addr in addrs.split(',') {
            let addr: SocketAddr = addr.parse().map_err(|_| InviteError("bad ip:port"))?;
            if addr.port() == 0 {
                return Err(InviteError("port zero"));
            }
            if list.contains(&addr) {
                return Err(InviteError("repeated address"));
            }
            list.push(addr);
        }
        if list.len() > MAX_ADDRS {
            return Err(InviteError("more than four addresses"));
        }
        Ok(Invite { id, addrs: list })
    }
}

impl fmt::Display for Invite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@", hex::encode(self.id.as_bytes()))?;
        for (i, addr) in self.addrs.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{addr}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invite_round_trips() {
        let invite = Invite {
            id: EndpointId::from_raw([0xa5; 32]),
            addrs: vec![
                "8.8.8.8:1".parse().unwrap(),
                "[2606:4700::1111]:443".parse().unwrap(),
            ],
        };
        let text = invite.to_string();
        assert_eq!(
            text,
            format!("{}@8.8.8.8:1,[2606:4700::1111]:443", "a5".repeat(32))
        );
        assert_eq!(text.parse(), Ok(invite.clone()));
        assert_eq!(
            text.to_uppercase().parse::<Invite>().map(|i| i.id),
            Ok(invite.id)
        );
    }

    #[test]
    fn a_bad_invite_is_refused() {
        let id = "a5".repeat(32);
        for bad in [
            format!("{id}"),
            format!("{id}@"),
            format!("{}@8.8.8.8:1", &id[1..]),
            format!("{id}x@8.8.8.8:1"),
            format!("{id}@8.8.8.8"),
            format!("{id}@8.8.8.8:0"),
            format!("{id}@8.8.8.8:1,8.8.8.8:1"),
            format!("{id}@8.8.8.8:1,8.8.8.8:2,8.8.8.8:3,8.8.8.8:4,8.8.8.8:5"),
        ] {
            assert!(bad.parse::<Invite>().is_err(), "{bad}");
        }
    }
}

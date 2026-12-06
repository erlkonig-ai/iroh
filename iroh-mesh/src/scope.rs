//! Which direct addresses a node accepts, keeps and hands on.
//!
//! One policy for every address the mesh touches: an INTRODUCE requester's
//! observed address, a FIND_PEERS answer it gives or receives, and an address
//! it saves after a dial. Globally routable unicast addresses with a nonzero
//! port are in scope. Loopback is in scope only where the node is configured
//! with [`Scope::Loopback`]. A shared private address class (RFC 1918, ULA,
//! CGNAT, link-local) does not establish a shared routing realm, so those
//! addresses are never in scope. An IPv4-mapped IPv6 address is normalized to
//! IPv4 and judged as IPv4.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::MAX_ADDRS;

/// The address realm a node serves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scope {
    /// Globally routable unicast addresses only.
    #[default]
    Global,
    /// Global addresses and loopback: a configured single-host scope.
    Loopback,
}

impl Scope {
    /// `address`, normalized, if it is in this scope.
    pub fn admit(self, address: SocketAddr) -> Option<SocketAddr> {
        if address.port() == 0 {
            return None;
        }
        let ip = match address.ip() {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        let eligible = if ip.is_loopback() {
            self == Scope::Loopback
        } else {
            match ip {
                IpAddr::V4(v4) => global_v4(v4),
                IpAddr::V6(v6) => global_v6(v6),
            }
        };
        eligible.then_some(SocketAddr::new(ip, address.port()))
    }

    /// The in-scope addresses among `addresses`, normalized, deduplicated and
    /// at most [`MAX_ADDRS`], in their given order.
    pub fn admit_list(self, addresses: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
        let mut list = Vec::new();
        for address in addresses {
            if let Some(address) = self.admit(address)
                && !list.contains(&address)
            {
                list.push(address);
                if list.len() == MAX_ADDRS {
                    break;
                }
            }
        }
        list
    }
}

fn global_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        // CGNAT, 100.64.0.0/10.
        || (a == 100 && (b & 0xC0) == 64)
        // IETF protocol assignments, 192.0.0.0/24.
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking, 198.18.0.0/15.
        || (a == 198 && (b & 0xFE) == 18)
        // Reserved, 240.0.0.0/4.
        || a >= 240)
}

fn global_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    // Global unicast is 2000::/3; within it, documentation (2001:db8::/32),
    // the IETF protocol assignments (2001::/23) and 6to4 (2002::/16) are not
    // routes here.
    (segments[0] & 0xE000) == 0x2000
        && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        && !(segments[0] == 0x2001 && segments[1] < 0x0200)
        && segments[0] != 0x2002
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn global_unicast_is_in_scope() {
        assert_eq!(
            Scope::Global.admit(at("8.8.8.8:443")),
            Some(at("8.8.8.8:443"))
        );
        assert_eq!(
            Scope::Global.admit(at("[2606:4700::1111]:443")),
            Some(at("[2606:4700::1111]:443"))
        );
    }

    #[test]
    fn a_shared_private_class_is_not_a_shared_realm() {
        for address in [
            "10.0.0.1:1",
            "172.16.0.1:1",
            "192.168.1.1:1",
            "100.64.0.1:1",
            "169.254.0.1:1",
            "[fd00::1]:1",
            "[fe80::1]:1",
        ] {
            assert_eq!(Scope::Global.admit(at(address)), None, "{address}");
            assert_eq!(
                Scope::Loopback.admit(at(address)),
                None,
                "{address} in loopback scope"
            );
        }
    }

    #[test]
    fn loopback_only_in_a_configured_loopback_scope() {
        assert_eq!(Scope::Global.admit(at("127.0.0.1:7")), None);
        assert_eq!(Scope::Global.admit(at("[::1]:7")), None);
        assert_eq!(
            Scope::Loopback.admit(at("127.0.0.1:7")),
            Some(at("127.0.0.1:7"))
        );
        assert_eq!(Scope::Loopback.admit(at("[::1]:7")), Some(at("[::1]:7")));
    }

    #[test]
    fn mapped_v4_is_normalized_and_judged_as_v4() {
        assert_eq!(
            Scope::Global.admit(at("[::ffff:8.8.8.8]:53")),
            Some(at("8.8.8.8:53"))
        );
        assert_eq!(Scope::Global.admit(at("[::ffff:10.0.0.1]:53")), None);
        assert_eq!(Scope::Global.admit(at("[::ffff:127.0.0.1]:53")), None);
        assert_eq!(
            Scope::Loopback.admit(at("[::ffff:127.0.0.1]:53")),
            Some(at("127.0.0.1:53"))
        );
    }

    #[test]
    fn no_port_unspecified_multicast_or_documentation() {
        for address in [
            "8.8.8.8:0",
            "0.0.0.0:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "192.0.2.1:1",
            "240.0.0.1:1",
            "[::]:1",
            "[ff02::1]:1",
            "[2001:db8::1]:1",
            "[2002::1]:1",
        ] {
            assert_eq!(Scope::Loopback.admit(at(address)), None, "{address}");
        }
    }

    #[test]
    fn a_list_is_normalized_deduplicated_and_bounded() {
        let list = Scope::Global.admit_list(
            [
                "8.8.8.8:1",
                "[::ffff:8.8.8.8]:1",
                "10.0.0.1:1",
                "8.8.8.8:2",
                "8.8.8.8:3",
                "8.8.8.8:4",
                "8.8.8.8:5",
            ]
            .map(at),
        );
        assert_eq!(
            list,
            ["8.8.8.8:1", "8.8.8.8:2", "8.8.8.8:3", "8.8.8.8:4"].map(at)
        );
    }
}

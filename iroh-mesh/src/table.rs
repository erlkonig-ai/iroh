//! The peer table: verified peers on an XOR routing table.
//!
//! A peer is verified only by direct evidence this node gathered itself: a
//! dial-back that reached it at its observed address (INTRODUCE), or this
//! node's own authenticated direct dial to it. A verification holds for the
//! table's lifetime from the moment it was made and is renewed only by fresh
//! evidence. A referral another node gave, a lookup answer or a failed dial
//! never renews it. FIND_PEERS answers carry the remaining lifetime, so a
//! node that re-reads an entry near its end learns the same end.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use xor_routing::{Params, PeerId, RouteState, RoutingKey, RoutingTable};

use crate::wire::Entry;

#[derive(Debug)]
struct Verified {
    addrs: Vec<SocketAddr>,
    at: Instant,
}

/// Verified peers, bounded by the routing table's buckets.
#[derive(Debug)]
pub struct PeerTable {
    routes: RoutingTable<Instant>,
    verified: HashMap<PeerId, Verified>,
    lifetime: Duration,
}

impl PeerTable {
    /// An empty table for `local`, whose verifications hold for `lifetime`.
    pub fn new(local: PeerId, params: Params, lifetime: Duration) -> Self {
        Self {
            routes: RoutingTable::with_params(local, params),
            verified: HashMap::new(),
            lifetime,
        }
    }

    /// How long a verification holds.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// Record direct evidence for `peer` at `addrs` (already in scope, at most
    /// four) as of `now`. Returns whether the table holds the peer.
    pub fn verify(&mut self, peer: PeerId, addrs: Vec<SocketAddr>, now: Instant) -> bool {
        if addrs.is_empty() {
            return false;
        }
        self.expire(now);
        if !self.routes.promote_authenticated(peer) {
            return false;
        }
        self.verified.insert(peer, Verified { addrs, at: now });
        true
    }

    /// `peer`'s verified addresses and remaining lifetime at `now`.
    pub fn get(&mut self, peer: PeerId, now: Instant) -> Option<Entry> {
        self.expire(now);
        self.verified.get(&peer).map(|v| self.entry(peer, v, now))
    }

    /// Up to `limit` verified peers nearest `target` at `now`, `except` left out.
    pub fn closest(
        &mut self,
        target: RoutingKey,
        limit: usize,
        except: PeerId,
        now: Instant,
    ) -> Vec<Entry> {
        self.expire(now);
        self.routes
            .closest_verified(target, limit.saturating_add(1), now)
            .into_iter()
            .filter(|peer| *peer != except)
            .filter_map(|peer| self.verified.get(&peer).map(|v| self.entry(peer, v, now)))
            .take(limit)
            .collect()
    }

    /// Verified peers held at `now`.
    pub fn len(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.verified.len()
    }

    /// Whether no verified peer is held at `now`.
    pub fn is_empty(&mut self, now: Instant) -> bool {
        self.len(now) == 0
    }

    /// The routing table, for an iterative lookup's bookkeeping. Candidates
    /// it learns there are never answered: only verified peers are.
    pub fn routes_mut(&mut self) -> &mut RoutingTable<Instant> {
        &mut self.routes
    }

    fn entry(&self, peer: PeerId, verified: &Verified, now: Instant) -> Entry {
        Entry {
            id: peer,
            remaining: (verified.at + self.lifetime).saturating_duration_since(now),
            addrs: verified.addrs.clone(),
        }
    }

    /// Drop every verification that ended at or before `now`, and its route.
    fn expire(&mut self, now: Instant) {
        let lifetime = self.lifetime;
        let routes = &mut self.routes;
        self.verified.retain(|peer, v| {
            let alive = now < v.at + lifetime;
            if !alive && routes.state(*peer) == Some(RouteState::Verified) {
                routes.remove(*peer);
            }
            alive
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn table(lifetime: Duration) -> PeerTable {
        PeerTable::new([0; 32], Params::default(), lifetime)
    }

    #[test]
    fn a_verification_ends_its_lifetime_after_it_was_made() {
        let start = Instant::now();
        let mut table = table(Duration::from_secs(600));
        assert!(table.verify([1; 32], vec![at("8.8.8.8:1")], start));
        let entry = table
            .get([1; 32], start + Duration::from_secs(100))
            .unwrap();
        assert_eq!(entry.remaining, Duration::from_secs(500));
        assert_eq!(entry.addrs, vec![at("8.8.8.8:1")]);
        assert!(
            table
                .get([1; 32], start + Duration::from_secs(600))
                .is_none()
        );
        assert_eq!(table.len(start + Duration::from_secs(600)), 0);
        assert_eq!(
            table.routes_mut().state([1; 32]),
            None,
            "the route goes with it"
        );
    }

    #[test]
    fn only_fresh_evidence_renews_and_rereading_does_not() {
        let start = Instant::now();
        let mut table = table(Duration::from_secs(600));
        table.verify([1; 32], vec![at("8.8.8.8:1")], start);
        // Re-reading near the end states the same end.
        let late = start + Duration::from_secs(590);
        assert_eq!(
            table.get([1; 32], late).unwrap().remaining,
            Duration::from_secs(10)
        );
        assert_eq!(
            table.closest([1; 32], 20, [0; 32], late)[0].remaining,
            Duration::from_secs(10)
        );
        // A candidate noted (as from a referral) does not renew it.
        table.routes_mut().note_candidate([1; 32], late);
        assert!(
            table
                .get([1; 32], start + Duration::from_secs(600))
                .is_none()
        );
        // Fresh evidence does, with the new address.
        table.verify([2; 32], vec![at("8.8.8.8:2")], start);
        table.verify([2; 32], vec![at("8.8.8.8:3")], late);
        let renewed = table
            .get([2; 32], start + Duration::from_secs(600))
            .unwrap();
        assert_eq!(renewed.remaining, Duration::from_secs(590));
        assert_eq!(renewed.addrs, vec![at("8.8.8.8:3")]);
    }

    #[test]
    fn closest_answers_verified_peers_only_and_leaves_out_the_asker() {
        let now = Instant::now();
        let mut table = table(Duration::from_secs(600));
        for byte in 1..=5u8 {
            table.verify([byte; 32], vec![at("8.8.8.8:1")], now);
        }
        table.routes_mut().note_candidate([6; 32], now);
        let answer = table.closest([4; 32], 3, [4; 32], now);
        let ids: Vec<_> = answer.iter().map(|e| e.id[0]).collect();
        assert_eq!(ids, vec![5, 1, 2]);
        assert!(
            table
                .closest([6; 32], 20, [0; 32], now)
                .iter()
                .all(|e| e.id != [6; 32])
        );
    }

    #[test]
    fn no_address_is_no_evidence() {
        let now = Instant::now();
        let mut table = table(Duration::from_secs(600));
        assert!(!table.verify([1; 32], vec![], now));
        assert!(table.is_empty(now));
    }
}

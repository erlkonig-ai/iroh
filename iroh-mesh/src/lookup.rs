//! [`MeshLookup`]: the address lookup a mesh node gives its endpoint.
//!
//! It answers a handle with the union of three sources:
//!
//! - pinned contacts (an invite, a configured seed): kept until changed;
//! - saved contacts: where this node last reached the peer directly, each
//!   with its observation time. One age limit applies, alike when contacts
//!   are reloaded from the store and when the lookup answers;
//! - referrals: addresses another node's FIND_PEERS answer gave, kept until
//!   the remaining lifetime that answer stated. A referral for a handle is
//!   complete: a newer one replaces it, never merges with it. Referrals are
//!   bounded per handle ([`MAX_ADDRS`]) and in total.
//!
//! Each source answers under its own provenance ([`PROVENANCE_PINNED`],
//! [`PROVENANCE_SAVED`], [`PROVENANCE_REFERRAL`]), so the transport never
//! conflates them. Every answer is a whole answer (`Item::whole_answer`): each
//! resolve gives every address the source vouches for now. Saved contacts and
//! referrals also state how long they stand (`Item::valid_for`), and the
//! transport does not dial a never-opened address past that unless another
//! source names it. An expired referral is thus not dialled from the
//! transport's cache, even while some other lookup run is still in flight.
//!
//! Nothing here authorizes anything: every dial still authenticates the
//! handle in TLS.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iroh::address_lookup::{AddressLookup, EndpointInfo, Error as LookupError, Item};
use iroh::{EndpointId, TransportAddr};
use n0_future::boxed::BoxStream;

use crate::MAX_ADDRS;
use crate::contacts::{Contact, freshest};

/// The provenance of pinned contacts' answers.
pub const PROVENANCE_PINNED: &str = "iroh-mesh/pinned";
/// The provenance of saved contacts' answers.
pub const PROVENANCE_SAVED: &str = "iroh-mesh/saved";
/// The provenance of referrals' answers.
pub const PROVENANCE_REFERRAL: &str = "iroh-mesh/referral";

/// One source's answer for one handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// Which of the three sources.
    pub provenance: &'static str,
    /// Its addresses, 1 to [`MAX_ADDRS`].
    pub addrs: Vec<SocketAddr>,
    /// How long they stand from now; `None` for pinned contacts.
    pub valid_for: Option<Duration>,
}

/// How long a saved contact stays usable after it was observed.
pub const SAVED_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// Handles with referrals one node keeps, at most.
pub const MAX_REFERRED_HANDLES: usize = 256;

#[derive(Debug)]
struct Referral {
    addrs: Vec<SocketAddr>,
    until: Instant,
}

#[derive(Debug)]
struct Inner {
    pinned: HashMap<EndpointId, Vec<SocketAddr>>,
    saved: HashMap<EndpointId, (SocketAddr, SystemTime)>,
    referrals: HashMap<EndpointId, Referral>,
    saved_max_age: Duration,
    max_referred: usize,
}

/// The mesh's address lookup. Clones share their state.
#[derive(Clone, Debug)]
pub struct MeshLookup {
    inner: Arc<Mutex<Inner>>,
}

impl Default for MeshLookup {
    fn default() -> Self {
        Self::new(SAVED_MAX_AGE, MAX_REFERRED_HANDLES)
    }
}

/// Whether something observed at `observed` is still usable at `now` under
/// `max_age`. The one age rule for saved contacts.
pub fn fresh(observed: SystemTime, now: SystemTime, max_age: Duration) -> bool {
    match now.duration_since(observed) {
        Ok(age) => age < max_age,
        // Observed in the future: a clock step; not trusted beyond the limit.
        Err(ahead) => ahead.duration() < max_age,
    }
}

impl MeshLookup {
    /// A lookup whose saved contacts last `saved_max_age` and which keeps
    /// referrals for at most `max_referred` handles.
    pub fn new(saved_max_age: Duration, max_referred: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                pinned: HashMap::new(),
                saved: HashMap::new(),
                referrals: HashMap::new(),
                saved_max_age,
                max_referred,
            })),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().expect("mesh lookup lock")
    }

    /// Pin `id` at `addrs` (at most [`MAX_ADDRS`] kept), replacing an earlier pin.
    /// No addresses unpins.
    pub fn pin(&self, id: EndpointId, addrs: impl IntoIterator<Item = SocketAddr>) {
        let addrs = dedup(addrs);
        let mut inner = self.lock();
        if addrs.is_empty() {
            inner.pinned.remove(&id);
        } else {
            inner.pinned.insert(id, addrs);
        }
    }

    /// The pinned handles.
    pub fn pinned(&self) -> Vec<EndpointId> {
        self.lock().pinned.keys().copied().collect()
    }

    /// Load saved contacts as of `now`: the freshest per handle, those past
    /// the age limit left out. Returns how many were kept.
    pub fn load_saved(&self, contacts: Vec<Contact>, now: SystemTime) -> usize {
        let mut inner = self.lock();
        let max_age = inner.saved_max_age;
        let mut kept = 0;
        for contact in freshest(contacts) {
            if fresh(contact.observed, now, max_age) {
                note_saved(&mut inner.saved, contact);
                kept += 1;
            }
        }
        kept
    }

    /// Note a direct reach this node made, as a saved contact.
    pub fn note_reached(&self, contact: Contact) {
        note_saved(&mut self.lock().saved, contact);
    }

    /// The saved handles still usable at `now`.
    pub fn saved(&self, now: SystemTime) -> Vec<EndpointId> {
        let inner = self.lock();
        inner
            .saved
            .iter()
            .filter(|(_, (_, observed))| fresh(*observed, now, inner.saved_max_age))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Refer `id` at `addrs` (already in scope) for `remaining` from `now`.
    /// The referral replaces any earlier one for `id`; no addresses or no
    /// remaining lifetime withdraws it. Past the handle bound, the referral
    /// that ends first is dropped.
    pub fn refer(
        &self,
        id: EndpointId,
        addrs: impl IntoIterator<Item = SocketAddr>,
        remaining: Duration,
        now: Instant,
    ) {
        let addrs = dedup(addrs);
        let mut inner = self.lock();
        if addrs.is_empty() || remaining.is_zero() {
            inner.referrals.remove(&id);
            return;
        }
        let until = now + remaining;
        inner.referrals.insert(id, Referral { addrs, until });
        if inner.referrals.len() > inner.max_referred {
            inner.referrals.retain(|_, r| r.until > now);
        }
        while inner.referrals.len() > inner.max_referred {
            let Some(first) = inner
                .referrals
                .iter()
                .filter(|(handle, _)| **handle != id)
                .min_by_key(|(handle, r)| (r.until, **handle))
                .map(|(handle, _)| *handle)
            else {
                break;
            };
            inner.referrals.remove(&first);
        }
    }

    /// `id`'s live referral at `now`: its addresses and remaining lifetime.
    pub fn referral(&self, id: EndpointId, now: Instant) -> Option<(Vec<SocketAddr>, Duration)> {
        let inner = self.lock();
        let r = inner.referrals.get(&id)?;
        (r.until > now).then(|| (r.addrs.clone(), r.until - now))
    }

    /// Handles with referrals kept, live or not yet pruned.
    pub fn referred_len(&self) -> usize {
        self.lock().referrals.len()
    }

    /// Each source's live answer for `id` at (`now`, `wall`): pinned, then saved if
    /// fresh, then referred if live, each with how long it still stands.
    pub fn answers(&self, id: EndpointId, now: Instant, wall: SystemTime) -> Vec<Answer> {
        let mut inner = self.lock();
        let mut out = Vec::new();
        if let Some(pinned) = inner.pinned.get(&id) {
            out.push(Answer {
                provenance: PROVENANCE_PINNED,
                addrs: pinned.clone(),
                valid_for: None,
            });
        }
        if let Some((addr, observed)) = inner.saved.get(&id)
            && fresh(*observed, wall, inner.saved_max_age)
        {
            let age = wall.duration_since(*observed).unwrap_or(Duration::ZERO);
            out.push(Answer {
                provenance: PROVENANCE_SAVED,
                addrs: vec![*addr],
                valid_for: Some(inner.saved_max_age.saturating_sub(age)),
            });
        }
        match inner.referrals.get(&id) {
            Some(r) if r.until > now => out.push(Answer {
                provenance: PROVENANCE_REFERRAL,
                addrs: r.addrs.clone(),
                valid_for: Some(r.until - now),
            }),
            Some(_) => {
                inner.referrals.remove(&id);
            }
            None => {}
        }
        out
    }

    /// Every address this lookup gives for `id` at (`now`, `wall`), deduplicated.
    pub fn addrs(&self, id: EndpointId, now: Instant, wall: SystemTime) -> Vec<SocketAddr> {
        let mut unique = Vec::new();
        for answer in self.answers(id, now, wall) {
            for addr in answer.addrs {
                if !unique.contains(&addr) {
                    unique.push(addr);
                }
            }
        }
        unique
    }
}

fn dedup(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in addrs {
        if !out.contains(&addr) {
            out.push(addr);
            if out.len() == MAX_ADDRS {
                break;
            }
        }
    }
    out
}

fn note_saved(saved: &mut HashMap<EndpointId, (SocketAddr, SystemTime)>, contact: Contact) {
    match saved.get(&contact.id) {
        Some((_, observed)) if *observed > contact.observed => {}
        _ => {
            saved.insert(contact.id, (contact.addr, contact.observed));
        }
    }
}

impl AddressLookup for MeshLookup {
    fn resolve(&self, endpoint_id: EndpointId) -> Option<BoxStream<Result<Item, LookupError>>> {
        let answers = self.answers(endpoint_id, Instant::now(), SystemTime::now());
        if answers.is_empty() {
            return None;
        }
        let items: Vec<_> = answers
            .into_iter()
            .map(|answer| {
                let info = EndpointInfo::new(endpoint_id).with_ip_addrs(answer.addrs);
                let item = Item::new(info, answer.provenance, None).whole_answer();
                Ok(match answer.valid_for {
                    Some(valid_for) => item.valid_for(valid_for),
                    None => item,
                })
            })
            .collect();
        Some(Box::pin(n0_future::stream::iter(items)))
    }
}

/// The transport addresses for `addrs`.
pub fn transport_addrs(addrs: &[SocketAddr]) -> Vec<TransportAddr> {
    addrs.iter().map(|a| TransportAddr::Ip(*a)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> EndpointId {
        EndpointId::from_raw([byte; 32])
    }

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_age_limit_on_reload_and_at_lookup() {
        let max_age = Duration::from_secs(100);
        let lookup = MeshLookup::new(max_age, 8);
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let now = Instant::now();
        let contact = |byte, age: u64| Contact {
            id: id(byte),
            addr: at("8.8.8.8:1"),
            observed: wall - Duration::from_secs(age),
        };
        // Reload: one at the limit is gone, one just inside it is kept.
        assert_eq!(
            lookup.load_saved(vec![contact(1, 100), contact(2, 99)], wall),
            1
        );
        assert!(lookup.addrs(id(1), now, wall).is_empty());
        assert_eq!(lookup.addrs(id(2), now, wall), vec![at("8.8.8.8:1")]);
        // Lookup: the same limit, one second later.
        assert!(
            lookup
                .addrs(id(2), now, wall + Duration::from_secs(1))
                .is_empty()
        );
        assert!(lookup.saved(wall + Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn the_freshest_saved_contact_wins_on_reload_and_after() {
        let lookup = MeshLookup::default();
        let wall = SystemTime::now();
        let now = Instant::now();
        let c = |addr, secs_ago| Contact {
            id: id(1),
            addr: at(addr),
            observed: wall - Duration::from_secs(secs_ago),
        };
        lookup.load_saved(
            vec![c("8.8.8.8:1", 10), c("8.8.8.8:2", 5), c("8.8.8.8:3", 20)],
            wall,
        );
        assert_eq!(lookup.addrs(id(1), now, wall), vec![at("8.8.8.8:2")]);
        lookup.note_reached(c("8.8.8.8:4", 30));
        assert_eq!(
            lookup.addrs(id(1), now, wall),
            vec![at("8.8.8.8:2")],
            "older is not newer"
        );
        lookup.note_reached(c("8.8.8.8:5", 0));
        assert_eq!(lookup.addrs(id(1), now, wall), vec![at("8.8.8.8:5")]);
    }

    #[test]
    fn a_referral_is_complete_and_ends_when_stated() {
        let lookup = MeshLookup::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        lookup.refer(
            id(1),
            [at("8.8.8.8:1"), at("8.8.8.8:2")],
            Duration::from_secs(10),
            now,
        );
        lookup.refer(id(1), [at("8.8.8.8:3")], Duration::from_secs(5), now);
        assert_eq!(
            lookup.addrs(id(1), now, wall),
            vec![at("8.8.8.8:3")],
            "replaced, not merged"
        );
        assert_eq!(
            lookup.referral(id(1), now + Duration::from_secs(4)),
            Some((vec![at("8.8.8.8:3")], Duration::from_secs(1)))
        );
        assert!(
            lookup
                .addrs(id(1), now + Duration::from_secs(5), wall)
                .is_empty()
        );
        assert_eq!(
            lookup.referred_len(),
            0,
            "an expired referral is dropped when asked"
        );
        lookup.refer(id(2), [at("8.8.8.8:1")], Duration::from_secs(5), now);
        lookup.refer(id(2), [at("8.8.8.8:1")], Duration::ZERO, now);
        assert_eq!(lookup.referred_len(), 0, "a zero lifetime withdraws");
    }

    #[test]
    fn referrals_are_bounded_per_handle_and_in_total() {
        let lookup = MeshLookup::new(SAVED_MAX_AGE, 3);
        let now = Instant::now();
        let many = (1..=6).map(|p| SocketAddr::new([8, 8, 8, 8].into(), p));
        lookup.refer(id(1), many, Duration::from_secs(10), now);
        assert_eq!(lookup.referral(id(1), now).unwrap().0.len(), MAX_ADDRS);
        lookup.refer(id(2), [at("8.8.8.8:1")], Duration::from_secs(5), now);
        lookup.refer(id(3), [at("8.8.8.8:1")], Duration::from_secs(20), now);
        lookup.refer(id(4), [at("8.8.8.8:1")], Duration::from_secs(1), now);
        assert_eq!(lookup.referred_len(), 3);
        assert!(
            lookup.referral(id(2), now).is_none(),
            "the one ending first went"
        );
        assert!(
            lookup.referral(id(4), now).is_some(),
            "the newest stays even if shortest"
        );
    }

    #[test]
    fn each_source_answers_apart_with_its_remaining_validity() {
        let lookup = MeshLookup::new(Duration::from_secs(100), 8);
        let now = Instant::now();
        let wall = SystemTime::now();
        lookup.pin(id(1), [at("8.8.8.8:1")]);
        lookup.note_reached(Contact {
            id: id(1),
            addr: at("8.8.8.8:2"),
            observed: wall - Duration::from_secs(30),
        });
        lookup.refer(id(1), [at("8.8.8.8:3")], Duration::from_secs(5), now);
        assert_eq!(
            lookup.answers(id(1), now + Duration::from_secs(1), wall),
            vec![
                Answer {
                    provenance: PROVENANCE_PINNED,
                    addrs: vec![at("8.8.8.8:1")],
                    valid_for: None
                },
                Answer {
                    provenance: PROVENANCE_SAVED,
                    addrs: vec![at("8.8.8.8:2")],
                    valid_for: Some(Duration::from_secs(70))
                },
                Answer {
                    provenance: PROVENANCE_REFERRAL,
                    addrs: vec![at("8.8.8.8:3")],
                    valid_for: Some(Duration::from_secs(4))
                },
            ]
        );
    }

    #[test]
    fn sources_unite_without_duplicates_and_pins_persist() {
        let lookup = MeshLookup::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        lookup.pin(id(1), [at("8.8.8.8:1")]);
        lookup.note_reached(Contact {
            id: id(1),
            addr: at("8.8.8.8:1"),
            observed: wall,
        });
        lookup.refer(id(1), [at("8.8.8.8:2")], Duration::from_secs(1), now);
        assert_eq!(
            lookup.addrs(id(1), now, wall),
            vec![at("8.8.8.8:1"), at("8.8.8.8:2")]
        );
        let much_later = now + Duration::from_secs(3600);
        let far_wall = wall + SAVED_MAX_AGE;
        assert_eq!(
            lookup.addrs(id(1), much_later, far_wall),
            vec![at("8.8.8.8:1")]
        );
        lookup.pin(id(1), []);
        assert!(lookup.addrs(id(1), much_later, far_wall).is_empty());
        assert!(
            lookup.resolve(id(9)).is_none(),
            "an unknown handle is not answered"
        );
    }
}

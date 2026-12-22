//! Bounded, transport-independent XOR routing.
//!
//! The table distinguishes identities merely named by another peer from peers
//! that answered a direct, authenticated request.  The lookup machine likewise
//! makes no network decisions: it yields a bounded batch and waits for its
//! caller to report either an authenticated response or a failure.
//!
//! The crate holds mechanics only. It knows no transport, record type or wire:
//! a caller decides what a key names, what a "direct, authenticated answer" is,
//! and when to ask. Time enters only as the `now` argument, so the same table
//! runs on a wall clock, a virtual clock or a test's fixed instant.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Add;
use std::time::Duration;

/// A 32-byte identity in the XOR keyspace.
pub type PeerId = [u8; 32];
/// An arbitrary point in the 256-bit XOR keyspace.
pub type RoutingKey = [u8; 32];

const BUCKET_COUNT: usize = std::mem::size_of::<PeerId>() * 8;

/// A point in time as the caller measures it: any copyable, ordered instant to
/// which a [`Duration`] can be added, such as [`std::time::Instant`].
pub trait Moment: Copy + Ord + Add<Duration, Output = Self> {}

impl<T> Moment for T where T: Copy + Ord + Add<Duration, Output = T> {}

/// The tunable bounds of a table and its lookups.
///
/// [`Params::default`] gives the values the content DHT has always used.
/// [`Params::new`] accepts only the supported range: `1 <= k <= MAX_K`,
/// `1 <= alpha <= k`, and both intervals at most [`MAX_INTERVAL`]. Outside it
/// a lookup could stall (no request allowed in flight), a bound could
/// overflow, or a deadline could not be represented.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Params {
    k: usize,
    alpha: usize,
    failure_cooldown: Duration,
    cooling_fallback_interval: Duration,
}

/// Number of peers retained in one XOR-distance bucket by default.
pub const K: usize = 20;
/// Maximum number of concurrent requests in one iterative lookup by default.
pub const ALPHA: usize = 3;
/// The largest supported `k`.
///
/// An API policy, not a derived limit: it keeps `256 * k` (the table's and a
/// lookup's bounds) far from overflow on every target, and far above what the
/// consumers use (the content DHT and iroh-mesh both use `K` = 20 and carry
/// route counts in one byte).
pub const MAX_K: usize = 1024;
/// The longest supported cooldown or fallback interval.
///
/// An API policy, not a derived limit: it keeps `now + interval` representable
/// for any clock a caller is likely to use, and is far above what the
/// consumers use (60 s and 10 s).
pub const MAX_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

impl Default for Params {
    fn default() -> Self {
        Self {
            k: K,
            alpha: ALPHA,
            failure_cooldown: Duration::from_secs(60),
            cooling_fallback_interval: Duration::from_secs(10),
        }
    }
}

/// A parameter outside the supported range of [`Params::new`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParamsError {
    /// `k` is zero or above [`MAX_K`].
    K,
    /// `alpha` is zero or above `k`.
    Alpha,
    /// An interval is above [`MAX_INTERVAL`].
    Interval,
}

impl std::fmt::Display for ParamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ParamsError::K => "k must be between 1 and MAX_K",
            ParamsError::Alpha => "alpha must be between 1 and k",
            ParamsError::Interval => "intervals must be at most MAX_INTERVAL",
        })
    }
}

impl std::error::Error for ParamsError {}

impl Params {
    /// Parameters in the supported range, or which one is outside it.
    ///
    /// - `k`: peers retained per bucket, and the size of a lookup's shortlist
    ///   and of its result.
    /// - `alpha`: maximum number of concurrent requests in one iterative lookup.
    /// - `failure_cooldown`: how long a peer whose request failed is withheld
    ///   from lookups and replies, whatever other peers say about it.
    /// - `cooling_fallback_interval`: how often one cooling route may be
    ///   selected as a fallback seed. This spaces selections; it is not
    ///   single-flight, since a request waiting for its first response can
    ///   outlast it. A responder that catches up is found again within about
    ///   this interval, not a whole cooldown.
    pub fn new(
        k: usize,
        alpha: usize,
        failure_cooldown: Duration,
        cooling_fallback_interval: Duration,
    ) -> Result<Self, ParamsError> {
        if k == 0 || k > MAX_K {
            return Err(ParamsError::K);
        }
        if alpha == 0 || alpha > k {
            return Err(ParamsError::Alpha);
        }
        if failure_cooldown > MAX_INTERVAL || cooling_fallback_interval > MAX_INTERVAL {
            return Err(ParamsError::Interval);
        }
        Ok(Self {
            k,
            alpha,
            failure_cooldown,
            cooling_fallback_interval,
        })
    }

    /// Peers retained per bucket; a lookup's shortlist and result size.
    pub fn k(&self) -> usize {
        self.k
    }

    /// Maximum concurrent requests in one iterative lookup.
    pub fn alpha(&self) -> usize {
        self.alpha
    }

    /// How long a failed peer is withheld.
    pub fn failure_cooldown(&self) -> Duration {
        self.failure_cooldown
    }

    /// How often one cooling route may be a fallback seed.
    pub fn cooling_fallback_interval(&self) -> Duration {
        self.cooling_fallback_interval
    }

    fn routing_capacity(&self) -> usize {
        BUCKET_COUNT * self.k
    }

    fn max_lookup_queries(&self) -> usize {
        self.routing_capacity()
    }
}

/// How much a table knows about a retained identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteState {
    /// The identity was named locally or by another peer.
    Candidate,
    /// The peer answered a direct request whose transport and capability were
    /// authenticated by the caller.
    Verified,
}

#[derive(Debug)]
struct Bucket<T> {
    entries: BTreeMap<PeerId, RouteState>,
    /// At most K recent local failures, independently of positive-route
    /// retention. Third-party referrals cannot erase or extend these deadlines.
    failed_until: BTreeMap<PeerId, Cooling<T>>,
}

impl<T> Default for Bucket<T> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            failed_until: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cooling<T> {
    until: T,
    /// The earliest time a retained route may next serve as a fallback seed
    /// while it cools; see [`RoutingTable::cooling_fallback`].
    next_fallback: T,
}

/// A deterministic, hard-bounded Kademlia-style routing table.
///
/// Each peer occupies the bucket selected by the most significant bit in its
/// XOR distance from `local`. A bucket retains at most [`Params::k`] positive
/// routes and independently at most that many recent learned-route failure
/// deadlines. Verified peers take precedence over candidates; ties are
/// resolved by XOR distance from the local peer and then by identity.
/// Consequently inserting the same evidence in a different order produces the
/// same table.
#[derive(Debug)]
pub struct RoutingTable<T> {
    local: PeerId,
    params: Params,
    buckets: [Bucket<T>; BUCKET_COUNT],
}

impl<T: Moment> RoutingTable<T> {
    /// Start empty, with the default [`Params`]. Routes come only from what
    /// the caller notes: authenticated answers, identities lookups name, and
    /// whatever first contacts the caller chooses to note.
    pub fn new(local: PeerId) -> Self {
        Self::with_params(local, Params::default())
    }

    /// Start empty with explicit bounds.
    pub fn with_params(local: PeerId, params: Params) -> Self {
        Self {
            local,
            params,
            buckets: std::array::from_fn(|_| Bucket::default()),
        }
    }

    /// The identity this table measures distance from.
    pub fn local(&self) -> PeerId {
        self.local
    }

    /// The bounds this table was built with.
    pub fn params(&self) -> Params {
        self.params
    }

    /// A table holding `peers` as candidates.
    pub fn with_candidates<I>(local: PeerId, peers: I, now: T) -> Self
    where
        I: IntoIterator<Item = PeerId>,
    {
        let mut routes = Self::new(local);
        for peer in peers {
            routes.note_candidate(peer, now);
        }
        routes
    }

    /// Remember an unverified identity without demoting an already verified
    /// route. Cooling learned routes are not admitted. Returns whether the
    /// identity survived admission and the positive-route bucket bound.
    pub fn note_candidate(&mut self, peer: PeerId, now: T) -> bool {
        if !self.query_eligible(peer, now) {
            return false;
        }
        self.insert(peer, RouteState::Candidate)
    }

    /// Promote a peer only after the caller observed a direct authenticated
    /// response. Returns whether the identity survived the bucket bound.
    pub fn promote_authenticated(&mut self, peer: PeerId) -> bool {
        if let Some(bucket) = bucket_index(self.local, peer) {
            self.buckets[bucket].failed_until.remove(&peer);
        }
        self.insert(peer, RouteState::Verified)
    }

    /// A local failed request outweighs unverified gossip for a finite window.
    /// This predicate is independent of positive-route bucket admission.
    pub fn query_eligible(&self, peer: PeerId, now: T) -> bool {
        bucket_index(self.local, peer)
            .and_then(|bucket| self.buckets[bucket].failed_until.get(&peer))
            .is_none_or(|cooling| now >= cooling.until)
    }

    /// Record a failed request to `peer`.
    ///
    /// A peer whose connection outlived its failed request keeps its route
    /// and only cools: a slow or reset request says nothing against the
    /// connection, and the route returns when the cooldown lapses. A failed
    /// fallback request extends the cooldown but not its fallback allowance.
    pub fn note_failure(&mut self, peer: PeerId, now: T, connected: bool) {
        if !connected {
            self.remove(peer);
        }
        let Some(bucket) = bucket_index(self.local, peer) else {
            return;
        };
        let k = self.params.k;
        let cooldown = self.params.failure_cooldown;
        let failures = &mut self.buckets[bucket].failed_until;
        // Expiry work and eviction inspect at most K entries in this bucket,
        // never a process-wide peer inventory. Positive-route eviction does
        // not erase recent failure evidence, nor does referral insertion.
        let next_fallback = failures
            .get(&peer)
            .map_or(now, |cooling| cooling.next_fallback);
        failures.retain(|_, cooling| now < cooling.until);
        failures.insert(
            peer,
            Cooling {
                until: now + cooldown,
                next_fallback,
            },
        );
        if failures.len() > k {
            let oldest = *failures
                .iter()
                .min_by_key(|(peer, cooling)| (cooling.until, **peer))
                .expect("an overfull failure bucket is nonempty")
                .0;
            failures.remove(&oldest);
        }
    }

    /// Remove failed route evidence.
    pub fn remove(&mut self, peer: PeerId) -> bool {
        let Some(bucket) = bucket_index(self.local, peer) else {
            return false;
        };
        self.buckets[bucket].entries.remove(&peer).is_some()
    }

    /// What the table holds for `peer`, cooling or not.
    pub fn state(&self, peer: PeerId) -> Option<RouteState> {
        bucket_index(self.local, peer)
            .and_then(|bucket| self.buckets[bucket].entries.get(&peer).copied())
    }

    /// Number of unique identities not cooling at `now`.
    pub fn len(&self, now: T) -> usize {
        self.all(now).len()
    }

    /// Whether no identity is eligible at `now`.
    pub fn is_empty(&self, now: T) -> bool {
        self.len(now) == 0
    }

    /// Number of retained identities, cooling ones included.
    pub fn learned_len(&self) -> usize {
        self.buckets.iter().map(|bucket| bucket.entries.len()).sum()
    }

    /// Return at most `limit` known identities ordered by XOR distance from
    /// `target`. Candidate status does not affect distance order.
    pub fn closest(&self, target: RoutingKey, limit: usize, now: T) -> Vec<PeerId> {
        let mut peers = self.all(now);
        peers.sort_unstable_by(|a, b| distance_cmp(target, *a, *b));
        peers.truncate(limit);
        peers
    }

    /// Like [`Self::closest`], but excludes identities that have never
    /// answered this process directly.
    pub fn closest_verified(&self, target: RoutingKey, limit: usize, now: T) -> Vec<PeerId> {
        let mut peers: Vec<_> =
            self.buckets
                .iter()
                .flat_map(|bucket| {
                    bucket.entries.iter().filter_map(|(peer, state)| {
                        (*state == RouteState::Verified).then_some(*peer)
                    })
                })
                .filter(|peer| self.query_eligible(*peer, now))
                .collect();
        peers.sort_unstable_by(|a, b| distance_cmp(target, *a, *b));
        peers.truncate(limit);
        peers
    }

    /// Up to `limit` retained routes nearest `target` that are cooling but
    /// whose peer `connected` still vouches for, each at most once per
    /// [`Params::cooling_fallback_interval`]. For a lookup with no eligible
    /// seed. The routes keep cooling, so they are neither advertised nor
    /// offered by [`Self::closest`] until a direct answer clears the cooldown
    /// or the ordinary cooldown lapses.
    pub fn cooling_fallback(
        &mut self,
        target: RoutingKey,
        limit: usize,
        now: T,
        connected: impl Fn(PeerId) -> bool,
    ) -> Vec<PeerId> {
        let mut peers: Vec<_> = self
            .buckets
            .iter()
            .flat_map(|bucket| {
                bucket.failed_until.iter().filter_map(|(peer, cooling)| {
                    (now < cooling.until
                        && now >= cooling.next_fallback
                        && bucket.entries.contains_key(peer))
                    .then_some(*peer)
                })
            })
            .filter(|peer| connected(*peer))
            .collect();
        peers.sort_unstable_by(|a, b| distance_cmp(target, *a, *b));
        peers.truncate(limit);
        let interval = self.params.cooling_fallback_interval;
        for peer in &peers {
            let bucket = bucket_index(self.local, *peer).expect("a retained route is not local");
            if let Some(cooling) = self.buckets[bucket].failed_until.get_mut(peer) {
                cooling.next_fallback = now + interval;
            }
        }
        peers
    }

    fn all(&self, now: T) -> Vec<PeerId> {
        self.buckets
            .iter()
            .flat_map(|bucket| bucket.entries.keys().copied())
            .filter(|peer| self.query_eligible(*peer, now))
            .collect()
    }

    fn insert(&mut self, peer: PeerId, state: RouteState) -> bool {
        let Some(index) = bucket_index(self.local, peer) else {
            return false;
        };
        let k = self.params.k;
        let local = self.local;
        let bucket = &mut self.buckets[index];
        bucket
            .entries
            .entry(peer)
            .and_modify(|old| {
                if state == RouteState::Verified {
                    *old = RouteState::Verified;
                }
            })
            .or_insert(state);

        if bucket.entries.len() > k {
            let mut ranked: Vec<_> = bucket
                .entries
                .iter()
                .map(|(peer, state)| (*peer, *state))
                .collect();
            ranked.sort_unstable_by(|(a, a_state), (b, b_state)| {
                route_rank(*a_state)
                    .cmp(&route_rank(*b_state))
                    .then_with(|| distance_cmp(local, *a, *b))
            });
            let retained: BTreeSet<_> = ranked.into_iter().take(k).map(|(peer, _)| peer).collect();
            bucket.entries.retain(|peer, _| retained.contains(peer));
        }
        bucket.entries.contains_key(&peer)
    }

    #[cfg(test)]
    fn bucket_len(&self, index: usize) -> usize {
        self.buckets[index].entries.len()
    }
}

fn route_rank(state: RouteState) -> u8 {
    match state {
        RouteState::Verified => 0,
        RouteState::Candidate => 1,
    }
}

/// The bucket `peer` occupies in a table centred on `local`, or `None` for
/// `local` itself: the position of the highest set bit of their XOR distance.
pub fn bucket_index(local: PeerId, peer: PeerId) -> Option<usize> {
    for (byte_index, (&local, &peer)) in local.iter().zip(&peer).enumerate() {
        let distance = local ^ peer;
        if distance != 0 {
            let bit_in_byte = 7 - distance.leading_zeros() as usize;
            return Some((std::mem::size_of::<PeerId>() - 1 - byte_index) * 8 + bit_in_byte);
        }
    }
    None
}

/// Order two identities by XOR distance from `target`, then by identity.
pub fn distance_cmp(target: RoutingKey, a: PeerId, b: PeerId) -> Ordering {
    a.iter()
        .zip(b)
        .zip(target)
        .map(|((&a, b), target)| (a ^ target).cmp(&(b ^ target)))
        .find(|ordering| !ordering.is_eq())
        .unwrap_or_else(|| a.cmp(&b))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LookupState {
    Pending,
    InFlight,
    Responded,
}

/// A synchronous control plane for one iterative XOR lookup.
///
/// The caller may issue every peer returned by [`Self::next_batch`] in
/// parallel.  It must eventually report each as either an authenticated
/// response or a failure. Candidate replies never verify their named peers;
/// only the peer that directly answered is promoted.
#[derive(Debug)]
pub struct IterativeLookup {
    local: PeerId,
    target: RoutingKey,
    params: Params,
    shortlist: BTreeMap<PeerId, LookupState>,
    queried: BTreeSet<PeerId>,
    authenticated_responders: Vec<PeerId>,
}

impl IterativeLookup {
    /// A lookup for `target` with the default [`Params`].
    pub fn new<I>(local: PeerId, target: RoutingKey, seeds: I) -> Self
    where
        I: IntoIterator<Item = PeerId>,
    {
        Self::with_params(local, target, seeds, Params::default())
    }

    /// A lookup for `target` with explicit bounds; use the same [`Params`]
    /// as the table it reports into.
    pub fn with_params<I>(local: PeerId, target: RoutingKey, seeds: I, params: Params) -> Self
    where
        I: IntoIterator<Item = PeerId>,
    {
        let mut lookup = Self {
            local,
            target,
            params,
            shortlist: BTreeMap::new(),
            queried: BTreeSet::new(),
            authenticated_responders: Vec::new(),
        };
        lookup.add_candidates(bounded_closest(target, local, params.k, seeds));
        lookup.trim_shortlist();
        lookup
    }

    /// The key this lookup converges on.
    pub fn target(&self) -> RoutingKey {
        self.target
    }

    /// Admit further seeds into a running lookup, the way [`Self::with_params`]
    /// admits its first ones: at most [`Params::k`] closest distinct
    /// identities, never the local one, never a peer this lookup already
    /// asked. Requests in flight and answers already recorded are unchanged,
    /// and the shortlist stays bounded.
    ///
    /// A seed is only a candidate to ask. It confers no authentication and
    /// touches no routing table; the caller filters seeds (for example by
    /// [`RoutingTable::query_eligible`]) before passing them in. Seeds may be
    /// added after every earlier request failed, which revives a finished
    /// lookup.
    pub fn add_seeds<I>(&mut self, seeds: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        let queried = &self.queried;
        let fresh = bounded_closest(
            self.target,
            self.local,
            self.params.k,
            seeds.into_iter().filter(|peer| !queried.contains(peer)),
        );
        self.add_candidates(fresh);
        self.trim_shortlist();
    }

    /// Mark and return the next closest batch, never exceeding
    /// [`Params::alpha`] concurrent requests. An empty batch with
    /// `is_finished() == false` means earlier requests are still in flight.
    pub fn next_batch(&mut self) -> Vec<PeerId> {
        self.next_batch_up_to(self.params.alpha)
    }

    /// Mark and return only requests that fit the caller's available slots,
    /// the remaining [`Params::alpha`] capacity, and the lookup's query
    /// budget. Apply these limits before marking any peer queried or in
    /// flight. An empty batch can leave pending candidates when the caller has
    /// no capacity.
    pub fn next_batch_up_to(&mut self, available: usize) -> Vec<PeerId> {
        let max_queries = self.params.max_lookup_queries();
        if self.queried.len() >= max_queries {
            self.shortlist
                .retain(|_, state| *state == LookupState::InFlight);
            return Vec::new();
        }

        let in_flight = self
            .shortlist
            .values()
            .filter(|state| **state == LookupState::InFlight)
            .count();
        let available = available.min(self.params.alpha.saturating_sub(in_flight));
        if available == 0 {
            return Vec::new();
        }

        let mut pending: Vec<_> = self
            .shortlist
            .iter()
            .filter_map(|(peer, state)| (*state == LookupState::Pending).then_some(*peer))
            .collect();
        pending.sort_unstable_by(|a, b| distance_cmp(self.target, *a, *b));
        pending.truncate(available.min(max_queries.saturating_sub(self.queried.len())));
        for peer in &pending {
            self.shortlist.insert(*peer, LookupState::InFlight);
            self.queried.insert(*peer);
        }
        pending
    }

    /// Accept the bounded routes of a reply from a peer in the current batch.
    ///
    /// `candidates` may itself be oversized or duplicate-heavy; only its
    /// deterministic [`Params::k`] closest distinct identities are retained.
    /// The responding peer is promoted, while every identity it names remains
    /// a candidate until that identity answers directly in a later batch.
    pub fn record_authenticated_response<I, T>(
        &mut self,
        peer: PeerId,
        candidates: I,
        routes: &mut RoutingTable<T>,
        now: T,
    ) -> bool
    where
        I: IntoIterator<Item = PeerId>,
        T: Moment,
    {
        if self.shortlist.get(&peer) != Some(&LookupState::InFlight) {
            return false;
        }

        self.shortlist.insert(peer, LookupState::Responded);
        self.authenticated_responders = bounded_closest(
            self.target,
            self.local,
            self.params.k,
            self.authenticated_responders
                .iter()
                .copied()
                .chain(std::iter::once(peer)),
        );
        routes.promote_authenticated(peer);
        let candidates = bounded_closest(
            self.target,
            self.local,
            self.params.k,
            candidates
                .into_iter()
                .filter(|candidate| routes.query_eligible(*candidate, now)),
        );
        for candidate in &candidates {
            routes.note_candidate(*candidate, now);
        }
        self.add_candidates(candidates);
        self.trim_shortlist();
        true
    }

    /// Complete one in-flight request as failed, remove its stale route
    /// unless the caller still holds a connection to the peer, and retain
    /// bounded local failure evidence across subsequent referrals.
    pub fn record_failure<T: Moment>(
        &mut self,
        peer: PeerId,
        routes: &mut RoutingTable<T>,
        connected: bool,
        now: T,
    ) -> bool {
        if self.shortlist.get(&peer) != Some(&LookupState::InFlight) {
            return false;
        }
        self.shortlist.remove(&peer);
        routes.note_failure(peer, now, connected);
        self.trim_shortlist();
        true
    }

    /// Fail issued requests still pending when the routing deadline expires.
    /// Unissued candidates and authenticated responders retain their evidence.
    pub fn record_timeouts<T: Moment>(
        &mut self,
        routes: &mut RoutingTable<T>,
        connected: impl Fn(PeerId) -> bool,
        now: T,
    ) -> usize {
        let in_flight: Vec<_> = self
            .shortlist
            .iter()
            .filter_map(|(peer, state)| (*state == LookupState::InFlight).then_some(*peer))
            .collect();
        for peer in &in_flight {
            self.record_failure(*peer, routes, connected(*peer), now);
        }
        in_flight.len()
    }

    /// Whether nothing is in flight and nothing worth asking remains.
    pub fn is_finished(&self) -> bool {
        let has_in_flight = self
            .shortlist
            .values()
            .any(|state| *state == LookupState::InFlight);
        let has_pending = self
            .shortlist
            .values()
            .any(|state| *state == LookupState::Pending);
        !has_in_flight && (!has_pending || self.queried.len() >= self.params.max_lookup_queries())
    }

    /// The at-most-K peers closest to the target that answered this lookup
    /// directly and authenticated successfully. This lookup-local evidence is
    /// independent of later routing-table eviction.
    pub fn closest_authenticated_responders(&self) -> &[PeerId] {
        &self.authenticated_responders
    }

    #[cfg(test)]
    fn shortlist_len(&self) -> usize {
        self.shortlist.len()
    }

    fn add_candidates<I>(&mut self, candidates: I)
    where
        I: IntoIterator<Item = PeerId>,
    {
        for peer in candidates {
            if peer != self.local && !self.queried.contains(&peer) {
                self.shortlist.entry(peer).or_insert(LookupState::Pending);
            }
        }
    }

    fn trim_shortlist(&mut self) {
        let mut ranked: Vec<_> = self
            .shortlist
            .iter()
            .filter_map(|(peer, state)| (*state != LookupState::InFlight).then_some(*peer))
            .collect();
        ranked.sort_unstable_by(|a, b| distance_cmp(self.target, *a, *b));
        let retained: BTreeSet<_> = ranked.into_iter().take(self.params.k).collect();
        self.shortlist
            .retain(|peer, state| *state == LookupState::InFlight || retained.contains(peer));
    }
}

/// Select a bounded, order-independent set of at most `limit` identities
/// closest to `target` from an untrusted iterator, without first collecting
/// the whole reply. `local` and duplicates are skipped.
pub fn bounded_closest<I>(target: RoutingKey, local: PeerId, limit: usize, peers: I) -> Vec<PeerId>
where
    I: IntoIterator<Item = PeerId>,
{
    let mut closest = Vec::with_capacity(limit);
    for peer in peers {
        if peer == local || closest.contains(&peer) {
            continue;
        }
        let position = closest
            .binary_search_by(|known| distance_cmp(target, *known, peer))
            .unwrap_or_else(|position| position);
        if position < limit {
            closest.insert(position, peer);
            closest.truncate(limit);
        }
    }
    closest
}

#[cfg(test)]
mod tests {
    use std::hint::black_box;
    use std::time::Instant;

    use super::*;

    fn id(n: u16) -> PeerId {
        let mut id = [0; 32];
        id[30..].copy_from_slice(&n.to_be_bytes());
        id
    }

    fn drive_lookup(
        local: PeerId,
        target: RoutingKey,
        seeds: Vec<PeerId>,
        network: &BTreeMap<PeerId, Vec<PeerId>>,
    ) -> (RoutingTable<Instant>, Vec<PeerId>) {
        let now = Instant::now();
        let mut routes = RoutingTable::with_candidates(local, seeds.clone(), now);
        let mut lookup = IterativeLookup::new(local, target, seeds);
        let mut contacted = Vec::new();
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            assert!(!batch.is_empty(), "driver has no abandoned in-flight work");
            for peer in batch {
                contacted.push(peer);
                if let Some(reply) = network.get(&peer) {
                    assert!(lookup.record_authenticated_response(
                        peer,
                        reply.iter().copied(),
                        &mut routes,
                        now
                    ));
                } else {
                    assert!(lookup.record_failure(peer, &mut routes, false, now));
                }
            }
        }
        (routes, contacted)
    }

    #[derive(Clone, Copy, Debug)]
    enum ProbeTopology {
        Full,
        Ring,
        XorBuckets,
    }

    impl ProbeTopology {
        fn name(self) -> &'static str {
            match self {
                Self::Full => "full",
                Self::Ring => "ring",
                Self::XorBuckets => "xor-buckets",
            }
        }
    }

    enum ProbeNetwork {
        Full(Vec<PeerId>),
        Links(BTreeMap<PeerId, Vec<PeerId>>),
    }

    impl ProbeNetwork {
        fn new(topology: ProbeTopology, peers: &[PeerId]) -> Self {
            let now = Instant::now();
            match topology {
                ProbeTopology::Full => Self::Full(peers.to_vec()),
                ProbeTopology::Ring => {
                    let mut ordered = peers.to_vec();
                    ordered.sort_unstable();
                    let mut links = BTreeMap::new();
                    for (index, peer) in ordered.iter().copied().enumerate() {
                        let mut neighbors = BTreeSet::new();
                        for step in 1..ordered.len() {
                            neighbors.insert(ordered[(index + step) % ordered.len()]);
                            if neighbors.len() == K {
                                break;
                            }
                            neighbors
                                .insert(ordered[(index + ordered.len() - step) % ordered.len()]);
                            if neighbors.len() == K {
                                break;
                            }
                        }
                        links.insert(peer, neighbors.into_iter().collect());
                    }
                    Self::Links(links)
                }
                ProbeTopology::XorBuckets => {
                    let mut links = BTreeMap::new();
                    for peer in peers.iter().copied() {
                        let mut routes = RoutingTable::new(peer);
                        for candidate in peers.iter().copied() {
                            routes.note_candidate(candidate, now);
                        }
                        links.insert(peer, routes.all(now));
                    }
                    Self::Links(links)
                }
            }
        }

        fn reply(&self, peer: PeerId, target: RoutingKey) -> Vec<PeerId> {
            let candidates: &[PeerId] = match self {
                Self::Full(peers) => peers,
                Self::Links(links) => links
                    .get(&peer)
                    .expect("every synthetic peer has a routing view"),
            };
            bounded_closest(target, peer, K, candidates.iter().copied())
        }
    }

    struct ProbeLookup {
        requests: usize,
        rounds: usize,
        contacted: BTreeSet<PeerId>,
        first_batch: BTreeSet<PeerId>,
    }

    fn probe_lookup(network: &ProbeNetwork, local: PeerId, target: RoutingKey) -> ProbeLookup {
        let now = Instant::now();
        let seeds = network.reply(local, target);
        let mut routes = RoutingTable::with_candidates(local, seeds.iter().copied(), now);
        let mut lookup = IterativeLookup::new(local, target, seeds);
        let mut contacted = BTreeSet::new();
        let mut first_batch = BTreeSet::new();
        let mut requests = 0;
        let mut rounds = 0;
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            assert!(!batch.is_empty(), "probe has no abandoned in-flight work");
            if rounds == 0 {
                first_batch.extend(batch.iter().copied());
            }
            rounds += 1;
            requests += batch.len();
            for peer in batch {
                contacted.insert(peer);
                assert!(lookup.record_authenticated_response(
                    peer,
                    network.reply(peer, target),
                    &mut routes,
                    now,
                ));
            }
        }
        black_box(lookup.closest_authenticated_responders());
        ProbeLookup {
            requests,
            rounds,
            contacted,
            first_batch,
        }
    }

    fn probe_bytes(domain: &'static str, index: usize) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(domain);
        hasher.update(&(index as u64).to_be_bytes());
        *hasher.finalize().as_bytes()
    }

    fn probe_targets(count: usize, shared_prefix_bits: usize) -> Vec<RoutingKey> {
        assert!(shared_prefix_bits <= 240 && shared_prefix_bits.is_multiple_of(8));
        let base = probe_bytes("xor-routing/lookup-probe-target-base/v1", 0);
        let prefix_bytes = shared_prefix_bits / 8;
        let suffix_bytes = 32 - prefix_bytes;
        if suffix_bytes < std::mem::size_of::<usize>() {
            assert!(count <= 1_usize << (suffix_bytes * 8));
        }
        (0..count)
            .map(|index| {
                let mut target = probe_bytes("xor-routing/lookup-probe-target/v1", index);
                target[..prefix_bytes].copy_from_slice(&base[..prefix_bytes]);
                let index = (index as u64).to_be_bytes();
                let copied = suffix_bytes.min(index.len());
                target[32 - copied..].copy_from_slice(&index[index.len() - copied..]);
                target
            })
            .collect()
    }

    fn adjacent_jaccard(sets: &[BTreeSet<PeerId>]) -> f64 {
        if sets.len() < 2 {
            return 0.0;
        }
        sets.windows(2)
            .map(|pair| {
                let intersection = pair[0].intersection(&pair[1]).count();
                let union = pair[0].union(&pair[1]).count();
                intersection as f64 / union as f64
            })
            .sum::<f64>()
            / (sets.len() - 1) as f64
    }

    fn scale_parameter(name: &str, default: usize) -> usize {
        std::env::var(name).map_or(default, |value| {
            value
                .parse::<usize>()
                .unwrap_or_else(|error| panic!("{name} must be a positive integer: {error}"))
        })
    }

    #[test]
    fn bucket_indices_follow_xor_magnitude() {
        let local = [0; 32];
        assert_eq!(bucket_index(local, local), None);
        assert_eq!(bucket_index(local, id(1)), Some(0));
        assert_eq!(bucket_index(local, id(2)), Some(1));
        let mut high = [0; 32];
        high[0] = 0x80;
        assert_eq!(bucket_index(local, high), Some(255));
    }

    #[test]
    fn noted_routes_start_as_candidates_and_self_is_ignored() {
        let now = Instant::now();
        let local = id(1);
        let table = RoutingTable::with_candidates(local, [local, id(2), id(2)], now);
        assert_eq!(table.len(now), 1);
        assert_eq!(table.learned_len(), 1);
        assert_eq!(table.state(local), None);
        assert_eq!(table.state(id(2)), Some(RouteState::Candidate));
        assert!(table.closest_verified(id(2), K, now).is_empty());
        assert_eq!(table.closest(id(2), K, now), vec![id(2)]);
    }

    #[test]
    fn direct_response_promotes_only_the_responder() {
        let now = Instant::now();
        let local = id(0);
        let seed = id(1);
        let named = id(2);
        let mut routes = RoutingTable::with_candidates(local, [seed], now);
        let mut lookup = IterativeLookup::new(local, named, [seed]);
        assert_eq!(lookup.next_batch(), vec![seed]);
        assert!(lookup.record_authenticated_response(seed, [named], &mut routes, now));
        assert_eq!(routes.state(seed), Some(RouteState::Verified));
        assert_eq!(routes.state(named), Some(RouteState::Candidate));

        assert_eq!(lookup.next_batch(), vec![named]);
        assert!(lookup.record_authenticated_response(named, [], &mut routes, now));
        assert_eq!(routes.state(named), Some(RouteState::Verified));
        assert!(lookup.is_finished());
    }

    #[test]
    fn learned_failure_cooldown_survives_gossip_and_expires() {
        let now = Instant::now();
        let local = id(0);
        let peer = id(2);
        let mut routes = RoutingTable::new(local);
        routes.promote_authenticated(peer);
        routes.note_failure(peer, now, false);
        let until = now + Params::default().failure_cooldown;
        let bucket = bucket_index(local, peer).unwrap();
        for _ in 0..3 {
            assert!(!routes.note_candidate(peer, now));
            assert!(!routes.closest(peer, K, now).contains(&peer));
            assert_eq!(routes.buckets[bucket].failed_until[&peer].until, until);
        }
        assert!(!routes.query_eligible(peer, now));
        assert!(!routes.query_eligible(
            peer,
            now + (Params::default().failure_cooldown - std::time::Duration::from_nanos(1))
        ));
        assert!(routes.query_eligible(peer, until));
    }

    #[test]
    fn direct_authenticated_recovery_clears_learned_failure_cooldown() {
        let now = Instant::now();
        let peer = id(2);
        let mut routes = RoutingTable::new(id(0));
        routes.note_failure(peer, now, false);
        assert!(!routes.query_eligible(peer, now));
        assert!(routes.promote_authenticated(peer));
        assert!(routes.query_eligible(peer, now));
        assert_eq!(routes.state(peer), Some(RouteState::Verified));
        assert_eq!(routes.closest(peer, K, now), vec![peer]);
    }

    #[test]
    fn referral_cooldown_is_independent_of_positive_bucket_retention() {
        let now = Instant::now();
        let local = id(0);
        let seed = id(1);
        let named = id(0xFFFF);
        let mut routes = RoutingTable::with_candidates(local, [seed], now);
        for n in 0x8000..0x8000 + K as u16 {
            routes.promote_authenticated(id(n));
        }
        assert!(!routes.note_candidate(named, now));
        assert!(routes.query_eligible(named, Instant::now()));

        // Healthy lookup-local referrals remain usable even when the long-lived
        // table's local-distance bucket cannot retain them.
        let mut first = IterativeLookup::new(local, named, [seed]);
        assert_eq!(first.next_batch(), vec![seed]);
        assert!(first.record_authenticated_response(seed, [named], &mut routes, now));
        assert_eq!(first.next_batch(), vec![named]);
        assert!(first.record_failure(named, &mut routes, false, now));
        assert_eq!(routes.state(named), None);

        // The same referral cannot bypass actual local failure evidence just
        // because the positive route was never retained.
        let mut second = IterativeLookup::new(local, named, [seed]);
        assert_eq!(second.next_batch(), vec![seed]);
        assert!(second.record_authenticated_response(seed, [named], &mut routes, now));
        assert!(second.next_batch().is_empty());
        assert!(second.is_finished());

        // Direct recovery also clears failure evidence independently of whether
        // that verified route survives the positive bucket's distance bound.
        assert!(!routes.promote_authenticated(named));
        let mut recovered = IterativeLookup::new(local, named, [seed]);
        assert_eq!(recovered.next_batch(), vec![seed]);
        assert!(recovered.record_authenticated_response(seed, [named], &mut routes, now));
        assert_eq!(recovered.next_batch(), vec![named]);
    }

    #[test]
    fn learned_failure_memory_is_bounded_and_expiry_reclamation_is_bucket_local() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        let bucket = bucket_index(local, id(0x8000)).unwrap();
        for n in 0..(K * 3) as u16 {
            routes.note_failure(
                id(0x8000 + n),
                now + std::time::Duration::from_nanos(u64::from(n)),
                false,
            );
            assert!(routes.buckets[bucket].failed_until.len() <= K);
        }
        assert_eq!(routes.buckets[bucket].failed_until.len(), K);
        assert_eq!(routes.learned_len(), 0);
        assert!(!routes.query_eligible(id(0x8000 + (K * 3 - 1) as u16), now));

        routes.note_failure(
            id(0xA000),
            now + Params::default().failure_cooldown + std::time::Duration::from_secs(1),
            false,
        );
        assert_eq!(routes.buckets[bucket].failed_until.len(), 1);
        assert_eq!(
            routes
                .buckets
                .iter()
                .map(|bucket| bucket.failed_until.len())
                .sum::<usize>(),
            1
        );
    }

    #[test]
    fn routing_bounds_are_hard_and_retention_is_order_independent() {
        let now = Instant::now();
        let local = [0; 32];
        let mut peers = Vec::new();
        for n in 1..=10_000_u32 {
            let mut peer = *blake3::hash(&n.to_be_bytes()).as_bytes();
            if peer == local {
                peer[31] = 1;
            }
            peers.push(peer);
        }

        let verified: Vec<_> = peers.iter().step_by(7).copied().collect();
        let mut forward = RoutingTable::new(local);
        let mut reverse = RoutingTable::new(local);
        for peer in &peers {
            forward.note_candidate(*peer, now);
        }
        for peer in peers.iter().rev() {
            reverse.note_candidate(*peer, now);
        }
        for peer in &verified {
            forward.promote_authenticated(*peer);
        }
        for peer in verified.iter().rev() {
            reverse.promote_authenticated(*peer);
        }

        assert!(forward.learned_len() <= Params::default().routing_capacity());
        assert!(reverse.learned_len() <= Params::default().routing_capacity());
        for index in 0..BUCKET_COUNT {
            assert!(forward.bucket_len(index) <= K);
            assert!(reverse.bucket_len(index) <= K);
        }
        assert_eq!(
            forward.closest([0xff; 32], Params::default().routing_capacity(), now),
            reverse.closest([0xff; 32], Params::default().routing_capacity(), now)
        );
        assert_eq!(
            forward.closest_verified([0xff; 32], Params::default().routing_capacity(), now),
            reverse.closest_verified([0xff; 32], Params::default().routing_capacity(), now)
        );

        // Candidate insertion alone is likewise independent of observation order.
        let mut forward_candidates = RoutingTable::new(local);
        let mut reverse_candidates = RoutingTable::new(local);
        for peer in &peers {
            forward_candidates.note_candidate(*peer, now);
        }
        for peer in peers.iter().rev() {
            reverse_candidates.note_candidate(*peer, now);
        }
        assert_eq!(
            forward_candidates.closest([0xff; 32], Params::default().routing_capacity(), now),
            reverse_candidates.closest([0xff; 32], Params::default().routing_capacity(), now)
        );

        let removed = forward.closest([0xff; 32], 1, now)[0];
        assert!(forward.remove(removed));
        assert_eq!(forward.state(removed), None);
        assert!(!forward.remove(removed));
    }

    #[test]
    fn closest_is_deterministic_xor_order() {
        let now = Instant::now();
        let table = RoutingTable::with_candidates(id(0), [id(7), id(2), id(5), id(1)], now);
        assert_eq!(table.closest(id(4), 3, now), vec![id(5), id(7), id(1)]);
        assert_eq!(table.closest(id(4), 3, now), table.closest(id(4), 3, now));
    }

    #[test]
    fn oversized_duplicate_reply_is_bounded_and_order_independent() {
        let now = Instant::now();
        let local = id(0);
        let seed = id(1);
        let target = id(600);
        let reply: Vec<_> = (2..=2_000).flat_map(|n| [id(n), id(n)]).collect();

        let mut forward_routes = RoutingTable::with_candidates(local, [seed], now);
        let mut forward = IterativeLookup::new(local, target, [seed]);
        assert_eq!(forward.next_batch(), vec![seed]);
        assert!(forward.record_authenticated_response(
            seed,
            reply.iter().copied(),
            &mut forward_routes,
            now
        ));

        let mut reverse_routes = RoutingTable::with_candidates(local, [seed], now);
        let mut reverse = IterativeLookup::new(local, target, [seed]);
        assert_eq!(reverse.next_batch(), vec![seed]);
        assert!(reverse.record_authenticated_response(
            seed,
            reply.iter().rev().copied(),
            &mut reverse_routes,
            now
        ));

        assert!(forward.shortlist_len() <= K);
        assert!(reverse.shortlist_len() <= K);
        assert_eq!(forward.next_batch(), reverse.next_batch());
    }

    #[test]
    fn sparse_line_discovers_the_target_progressively() {
        let mut network = BTreeMap::new();
        for n in 1..8 {
            network.insert(id(n), vec![id(n + 1)]);
        }
        network.insert(id(8), Vec::new());

        let (routes, contacted) = drive_lookup(id(0), id(8), vec![id(1)], &network);
        assert_eq!(contacted, (1..=8).map(id).collect::<Vec<_>>());
        assert_eq!(routes.state(id(8)), Some(RouteState::Verified));
    }

    #[test]
    fn sparse_ring_discovers_without_requerying() {
        let mut network = BTreeMap::new();
        for n in 1..=9 {
            let previous = if n == 1 { 9 } else { n - 1 };
            let next = if n == 9 { 1 } else { n + 1 };
            network.insert(id(n), vec![id(previous), id(next)]);
        }

        let (_, contacted) = drive_lookup(id(0), id(6), vec![id(1)], &network);
        assert!(contacted.contains(&id(6)));
        assert_eq!(
            contacted.len(),
            contacted.iter().copied().collect::<BTreeSet<_>>().len()
        );
        assert!(contacted.len() <= network.len());
    }

    #[test]
    fn batches_respect_alpha_and_failures_terminate() {
        let now = Instant::now();
        let local = id(0);
        let seeds: Vec<_> = (1..=K as u16).map(id).collect();
        let mut routes = RoutingTable::with_candidates(local, seeds.iter().copied(), now);
        let mut lookup = IterativeLookup::new(local, id(100), seeds);
        let mut contacted = 0;

        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            assert!(!batch.is_empty());
            assert!(batch.len() <= ALPHA);
            contacted += batch.len();
            for peer in batch {
                assert!(lookup.record_failure(peer, &mut routes, false, now));
            }
        }
        assert_eq!(contacted, K);
        assert_eq!(routes.learned_len(), 0);
        assert_eq!(routes.len(now), 0);
    }

    #[test]
    fn added_seeds_revive_a_lookup_after_a_dead_first_wave() {
        let now = Instant::now();
        let local = id(0);
        let target = id(100);
        let mut routes = RoutingTable::new(local);
        let mut lookup = IterativeLookup::new(local, target, [id(1)]);

        assert_eq!(lookup.next_batch(), vec![id(1)]);
        assert!(lookup.record_failure(id(1), &mut routes, false, now));
        assert!(lookup.is_finished());

        // The dead seed is not asked again; the new ones are, closest first.
        lookup.add_seeds([id(1), id(3), id(2)]);
        assert!(!lookup.is_finished());
        assert_eq!(lookup.next_batch(), vec![id(2), id(3)]);
        // A seed is only a candidate to ask: no table entry, no responder.
        assert_eq!(routes.state(id(2)), None);
        assert_eq!(routes.state(id(3)), None);
        assert!(lookup.closest_authenticated_responders().is_empty());

        assert!(lookup.record_authenticated_response(id(2), [target], &mut routes, now));
        assert!(lookup.record_failure(id(3), &mut routes, false, now));
        assert_eq!(routes.state(id(2)), Some(RouteState::Verified));
        assert_eq!(lookup.next_batch(), vec![target]);
        assert!(lookup.record_authenticated_response(target, [], &mut routes, now));
        assert!(lookup.is_finished());
        assert_eq!(lookup.closest_authenticated_responders(), &[target, id(2)]);
    }

    #[test]
    fn added_seeds_skip_asked_duplicate_and_local_peers_and_keep_requests_in_flight() {
        let now = Instant::now();
        let local = id(0);
        let target = id(100);
        let mut routes = RoutingTable::new(local);
        let mut lookup = IterativeLookup::new(local, target, [id(1), id(2)]);

        assert_eq!(lookup.next_batch_up_to(1), vec![id(1)]);
        assert!(lookup.record_authenticated_response(id(1), [], &mut routes, now));
        assert_eq!(lookup.next_batch_up_to(1), vec![id(2)]);

        // id(1) answered, id(2) is in flight: neither becomes pending again.
        lookup.add_seeds([id(1), id(2), id(2), local, id(3), id(3)]);
        assert_eq!(lookup.shortlist_len(), 3);
        assert_eq!(lookup.next_batch(), vec![id(3)]);
        assert!(lookup.next_batch().is_empty());

        // The request in flight completes as before; an answered one cannot
        // answer twice.
        assert!(lookup.record_authenticated_response(id(2), [], &mut routes, now));
        assert!(!lookup.record_authenticated_response(id(1), [], &mut routes, now));
        assert!(lookup.record_failure(id(3), &mut routes, false, now));
        assert!(lookup.is_finished());
        assert_eq!(lookup.closest_authenticated_responders(), &[id(1), id(2)]);
    }

    #[test]
    fn added_seeds_are_bounded_by_k_and_keep_the_closest() {
        let now = Instant::now();
        let params = Params::new(4, 2, Duration::from_secs(60), Duration::from_secs(10))
            .expect("supported parameters");
        let local = id(0);
        let target = id(100);
        let mut routes = RoutingTable::with_params(local, params);
        let mut lookup = IterativeLookup::with_params(local, target, [], params);
        assert!(lookup.is_finished());

        let offered: Vec<_> = (1..=40).map(id).collect();
        lookup.add_seeds(offered.iter().copied());
        assert_eq!(lookup.shortlist_len(), params.k());

        let mut expected = offered.clone();
        expected.sort_unstable_by(|a, b| distance_cmp(target, *a, *b));
        let mut contacted = Vec::new();
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            assert!(!batch.is_empty() && batch.len() <= params.alpha());
            for peer in batch {
                contacted.push(peer);
                assert!(lookup.record_failure(peer, &mut routes, false, now));
            }
        }
        assert_eq!(contacted, expected[..params.k()]);

        // Offered again, the asked ones are skipped and the next K are admitted.
        lookup.add_seeds(offered.iter().copied());
        assert_eq!(lookup.shortlist_len(), params.k());
        let mut second = Vec::new();
        while !lookup.is_finished() {
            for peer in lookup.next_batch() {
                second.push(peer);
                assert!(lookup.record_failure(peer, &mut routes, false, now));
            }
        }
        assert_eq!(second, expected[params.k()..2 * params.k()]);
    }

    #[test]
    fn lookup_zero_capacity_leaves_candidates_unissued() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        for n in 1..=4 {
            routes.promote_authenticated(id(n));
        }
        let mut lookup = IterativeLookup::new(local, local, routes.closest(local, K, now));

        assert!(lookup.next_batch_up_to(0).is_empty());
        assert!(lookup.queried.is_empty());
        assert!(!lookup.is_finished());
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 0);
        assert!((1..=4).all(|n| routes.state(id(n)) == Some(RouteState::Verified)));
        assert_eq!(lookup.next_batch(), vec![id(1), id(2), id(3)]);
    }

    #[test]
    fn lookup_partial_capacity_never_times_out_unissued_peers() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        for n in 1..=5 {
            routes.promote_authenticated(id(n));
        }
        let mut lookup = IterativeLookup::new(local, local, routes.closest(local, K, now));

        assert_eq!(lookup.next_batch_up_to(1), vec![id(1)]);
        assert!(lookup.next_batch_up_to(0).is_empty());
        assert_eq!(lookup.queried, BTreeSet::from([id(1)]));
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 1);
        assert_eq!(routes.state(id(1)), None);
        assert!((2..=5).all(|n| routes.state(id(n)) == Some(RouteState::Verified)));

        assert_eq!(lookup.next_batch_up_to(2), vec![id(2), id(3)]);
        assert!(lookup.record_authenticated_response(id(2), [], &mut routes, now));
        assert_eq!(lookup.next_batch_up_to(1), vec![id(4)]);
        assert!(!lookup.queried.contains(&id(5)));
        assert!(!lookup.record_authenticated_response(id(5), [], &mut routes, now));
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 2);
        assert_eq!(routes.state(id(5)), Some(RouteState::Verified));
        assert_eq!(lookup.next_batch_up_to(ALPHA), vec![id(5)]);
    }

    #[test]
    fn lookup_shared_capacity_preserves_alpha_across_refills() {
        let now = Instant::now();
        let local = id(0);
        let seeds = (1..=6).map(id).collect::<Vec<_>>();
        let mut routes = RoutingTable::with_candidates(local, seeds.iter().copied(), now);
        let mut lookup = IterativeLookup::new(local, local, seeds);

        assert_eq!(lookup.next_batch_up_to(2), vec![id(1), id(2)]);
        assert_eq!(lookup.next_batch_up_to(usize::MAX), vec![id(3)]);
        assert!(lookup.next_batch_up_to(1).is_empty());
        assert!(lookup.record_authenticated_response(id(1), [], &mut routes, now));
        assert_eq!(lookup.next_batch_up_to(1), vec![id(4)]);
        assert!(lookup.next_batch_up_to(usize::MAX).is_empty());
        assert!(lookup.record_authenticated_response(id(2), [], &mut routes, now));
        assert_eq!(lookup.next_batch(), vec![id(5)]);
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), ALPHA);
        assert_eq!(lookup.queried, (1..=5).map(id).collect::<BTreeSet<_>>());
        assert_eq!(lookup.next_batch_up_to(usize::MAX), vec![id(6)]);
    }

    #[test]
    fn lookup_shared_capacity_respects_remaining_query_budget() {
        let now = Instant::now();
        let local = id(0);
        let seeds = [id(1), id(2), id(3)];
        let mut routes = RoutingTable::with_candidates(local, seeds, now);
        let mut lookup = IterativeLookup::new(local, local, seeds);
        // Place the lookup at its hard budget boundary without thousands of
        // preliminary request/completion pairs unrelated to this regression.
        lookup.queried.extend(
            (100..)
                .map(id)
                .take(Params::default().max_lookup_queries() - 1),
        );

        assert_eq!(lookup.next_batch_up_to(usize::MAX), vec![id(1)]);
        assert_eq!(lookup.queried.len(), Params::default().max_lookup_queries());
        assert!(lookup.next_batch_up_to(usize::MAX).is_empty());
        assert!(!lookup.is_finished());
        assert!(!lookup.queried.contains(&id(2)));
        assert!(!lookup.queried.contains(&id(3)));
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 1);
        assert!(lookup.is_finished());
    }

    #[test]
    fn routing_timeout_fails_only_issued_unanswered_requests() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        for n in 1..=4 {
            routes.promote_authenticated(id(n));
        }
        let mut lookup = IterativeLookup::new(local, local, routes.closest(local, K, now));
        assert_eq!(lookup.next_batch(), vec![id(1), id(2), id(3)]);
        assert!(lookup.record_authenticated_response(id(1), [], &mut routes, now));

        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 2);
        assert_eq!(routes.state(id(1)), Some(RouteState::Verified));
        assert_eq!(routes.state(id(2)), None);
        assert_eq!(routes.state(id(3)), None);
        assert_eq!(routes.state(id(4)), Some(RouteState::Verified));
        assert_eq!(lookup.closest_authenticated_responders(), &[id(1)]);
        assert_eq!(lookup.record_timeouts(&mut routes, |_| false, now), 0);
        assert_eq!(lookup.next_batch(), vec![id(4)]);
    }

    #[test]
    fn routing_timeout_cools_a_connected_route_without_forgetting_it() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        for n in 1..=2 {
            routes.promote_authenticated(id(n));
        }
        let mut lookup = IterativeLookup::new(local, local, routes.closest(local, K, now));
        assert_eq!(lookup.next_batch(), vec![id(1), id(2)]);

        assert_eq!(
            lookup.record_timeouts(&mut routes, |peer| peer == id(1), now),
            2
        );
        assert_eq!(routes.state(id(1)), Some(RouteState::Verified));
        assert_eq!(routes.state(id(2)), None);
        assert!(routes.closest(local, K, now).is_empty());
        assert!(routes.closest_verified(local, K, now).is_empty());
        // Gossip cannot restore either.
        assert!(!routes.note_candidate(id(2), now));
    }

    #[test]
    fn a_cooling_fallback_seed_is_not_advertised_until_it_answers() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        for n in 1..=3 {
            routes.promote_authenticated(id(n));
            routes.note_failure(id(n), now, n != 3);
        }
        // Only retained routes of live connections stand in.
        assert_eq!(
            routes.cooling_fallback(local, K, now, |peer| peer != id(2)),
            vec![id(1)]
        );
        assert!(routes.closest(local, K, now).is_empty());
        assert!(routes.closest_verified(local, K, now).is_empty());
        assert!(!routes.query_eligible(id(1), now));

        let mut lookup = IterativeLookup::new(local, local, [id(1)]);
        assert_eq!(lookup.next_batch(), vec![id(1)]);
        assert!(lookup.record_authenticated_response(id(1), [], &mut routes, now));
        assert_eq!(routes.closest_verified(local, K, now), vec![id(1)]);
    }

    #[test]
    fn a_cooling_route_stands_in_once_per_fallback_interval() {
        let now = Instant::now();
        let local = id(0);
        let mut routes = RoutingTable::new(local);
        routes.promote_authenticated(id(1));
        routes.note_failure(id(1), now, true);
        assert_eq!(
            routes.cooling_fallback(local, K, now, |_| true),
            vec![id(1)]
        );
        let second = std::time::Duration::from_secs(1);
        assert!(
            routes
                .cooling_fallback(local, K, now + second, |_| true)
                .is_empty()
        );
        // The fallback request failing again extends the cooldown, never the
        // fallback allowance.
        routes.note_failure(id(1), now + second, true);
        let early = now + (Params::default().cooling_fallback_interval - second);
        assert!(
            routes
                .cooling_fallback(local, K, early, |_| true)
                .is_empty()
        );
        let due = now + Params::default().cooling_fallback_interval;
        assert_eq!(
            routes.cooling_fallback(local, K, due, |_| true),
            vec![id(1)]
        );
    }

    #[test]
    fn lookup_retains_target_near_authenticated_responders_after_route_eviction() {
        let now = Instant::now();
        let local = id(0);
        let responder = id(0xffff);
        let target: RoutingKey = responder;
        let mut routes = RoutingTable::with_candidates(local, [responder], now);
        let mut lookup = IterativeLookup::new(local, target, [responder]);

        assert_eq!(lookup.next_batch(), vec![responder]);
        assert!(lookup.record_authenticated_response(responder, [], &mut routes, now));
        assert_eq!(lookup.closest_authenticated_responders(), &[responder]);

        // All peers occupy the same local-distance bucket. The long-lived
        // table prefers the K routes nearer `local`, but lookup results remain
        // ranked by the arbitrary lookup target.
        for n in 0x8000..0x8000 + K as u16 {
            routes.promote_authenticated(id(n));
        }
        assert!(
            !routes
                .closest_verified(target, Params::default().routing_capacity(), now)
                .contains(&responder)
        );
        assert_eq!(lookup.closest_authenticated_responders(), &[responder]);
    }

    #[test]
    fn lookup_responder_result_is_bounded_and_target_ordered() {
        let now = Instant::now();
        let local = id(0);
        let target = id(25);
        let mut routes = RoutingTable::with_candidates(local, [id(1)], now);
        let mut lookup = IterativeLookup::new(local, target, [id(1)]);

        for n in 1..=25 {
            assert_eq!(lookup.next_batch(), vec![id(n)]);
            let next = (n < 25).then(|| id(n + 1));
            assert!(lookup.record_authenticated_response(
                id(n),
                next.into_iter(),
                &mut routes,
                now
            ));
        }

        let responders = lookup.closest_authenticated_responders();
        assert_eq!(responders.len(), K);
        assert_eq!(responders[0], target);
        assert!(!responders.contains(&id(2)));
        assert!(
            responders
                .windows(2)
                .all(|pair| distance_cmp(target, pair[0], pair[1]).is_le())
        );
    }

    #[test]
    fn unsolicited_or_duplicate_completion_cannot_promote() {
        let now = Instant::now();
        let local = id(0);
        let seed = id(1);
        let stranger = id(2);
        let mut routes = RoutingTable::with_candidates(local, [seed], now);
        let mut lookup = IterativeLookup::new(local, stranger, [seed]);

        assert!(!lookup.record_authenticated_response(stranger, [], &mut routes, now));
        assert_eq!(routes.state(stranger), None);
        assert_eq!(lookup.next_batch(), vec![seed]);
        assert!(lookup.record_authenticated_response(seed, [stranger], &mut routes, now));
        assert!(!lookup.record_authenticated_response(seed, [], &mut routes, now));
    }

    #[test]
    fn lookup_probe_topologies_terminate_with_bounded_unique_requests() {
        let peers = (0..64)
            .map(|index| probe_bytes("xor-routing/lookup-probe-peer/v1", index))
            .collect::<Vec<_>>();
        let local = peers[0];
        let target = probe_targets(1, 0)[0];
        for topology in [
            ProbeTopology::Full,
            ProbeTopology::Ring,
            ProbeTopology::XorBuckets,
        ] {
            let network = ProbeNetwork::new(topology, &peers);
            let observed = probe_lookup(&network, local, target);
            assert_eq!(observed.requests, observed.contacted.len());
            assert!(observed.requests <= peers.len() - 1);
            assert!(observed.rounds <= observed.requests);
            assert!(observed.first_batch.len() <= ALPHA);
        }
    }

    #[test]
    fn default_params_are_the_content_dht_constants() {
        let params = Params::default();
        assert_eq!(params.k, 20);
        assert_eq!(params.alpha, 3);
        assert_eq!(params.failure_cooldown, std::time::Duration::from_secs(60));
        assert_eq!(
            params.cooling_fallback_interval,
            std::time::Duration::from_secs(10)
        );
        assert_eq!(params.routing_capacity(), 256 * 20);
        assert_eq!(params.max_lookup_queries(), 256 * 20);
    }

    #[test]
    fn explicit_params_bound_buckets_batches_and_results() {
        let now = Instant::now();
        let defaults = Params::default();
        let params = Params::new(
            2,
            1,
            defaults.failure_cooldown(),
            defaults.cooling_fallback_interval(),
        )
        .unwrap();
        let local = id(0);
        let mut routes = RoutingTable::with_params(local, params);
        for n in 0x8000..0x8010 {
            routes.note_candidate(id(n), now);
        }
        assert_eq!(
            routes.bucket_len(bucket_index(local, id(0x8000)).unwrap()),
            2
        );
        let seeds: Vec<_> = (1..=8).map(id).collect();
        let mut lookup = IterativeLookup::with_params(local, id(1), seeds, params);
        assert_eq!(lookup.next_batch(), vec![id(1)]);
        assert!(lookup.record_authenticated_response(id(1), (2..=8).map(id), &mut routes, now));
        assert!(lookup.shortlist_len() <= 2);
        assert!(lookup.closest_authenticated_responders().len() <= 2);
    }

    #[test]
    fn params_outside_the_supported_range_are_refused() {
        let minute = std::time::Duration::from_secs(60);
        let over = MAX_INTERVAL + std::time::Duration::from_nanos(1);
        assert_eq!(Params::new(0, 1, minute, minute), Err(ParamsError::K));
        assert_eq!(
            Params::new(MAX_K + 1, 1, minute, minute),
            Err(ParamsError::K)
        );
        assert_eq!(
            Params::new(usize::MAX, 1, minute, minute),
            Err(ParamsError::K)
        );
        assert_eq!(Params::new(20, 0, minute, minute), Err(ParamsError::Alpha));
        assert_eq!(Params::new(20, 21, minute, minute), Err(ParamsError::Alpha));
        assert_eq!(Params::new(20, 3, over, minute), Err(ParamsError::Interval));
        assert_eq!(Params::new(20, 3, minute, over), Err(ParamsError::Interval));
        let defaults = Params::default();
        assert_eq!(
            Params::new(
                K,
                ALPHA,
                defaults.failure_cooldown(),
                defaults.cooling_fallback_interval()
            ),
            Ok(defaults)
        );
    }

    #[test]
    fn the_edges_of_the_supported_range_work() {
        let now = Instant::now();
        let zero = std::time::Duration::ZERO;
        // k = alpha = 1, no cooldown: a lookup asks one peer at a time and finishes.
        let smallest = Params::new(1, 1, zero, zero).unwrap();
        let mut routes = RoutingTable::with_params(id(0), smallest);
        let mut lookup = IterativeLookup::with_params(id(0), id(9), (1..=4).map(id), smallest);
        let mut asked = 0;
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            assert_eq!(batch.len(), 1, "alpha 1 is one request in flight");
            lookup.record_authenticated_response(batch[0], std::iter::empty(), &mut routes, now);
            asked += 1;
            assert!(asked <= 4, "the lookup ends");
        }
        assert!(lookup.closest_authenticated_responders().len() <= 1);
        // k = alpha = MAX_K, the longest intervals: bounds are representable.
        let largest = Params::new(MAX_K, MAX_K, MAX_INTERVAL, MAX_INTERVAL).unwrap();
        assert_eq!(largest.routing_capacity(), 256 * MAX_K);
        let mut routes = RoutingTable::with_params(id(0), largest);
        routes.note_failure(id(5), now, false);
        assert!(!routes.query_eligible(
            id(5),
            now + MAX_INTERVAL - std::time::Duration::from_secs(1)
        ));
        assert!(routes.query_eligible(id(5), now + MAX_INTERVAL));
    }

    /// A caller's own clock, such as a simulation's virtual time, works as is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Tick(u64);

    impl std::ops::Add<std::time::Duration> for Tick {
        type Output = Tick;
        fn add(self, d: std::time::Duration) -> Tick {
            Tick(self.0 + d.as_secs())
        }
    }

    #[test]
    fn a_virtual_clock_drives_the_cooldown() {
        let mut routes = RoutingTable::new(id(0));
        let peer = id(7);
        routes.note_failure(peer, Tick(100), false);
        assert!(!routes.note_candidate(peer, Tick(159)));
        assert!(routes.note_candidate(peer, Tick(160)));
        assert_eq!(routes.closest(peer, K, Tick(160)), vec![peer]);
    }

    /// Deterministic, opt-in capacity probe for the private iterative XOR
    /// lookup. All work is in-process: elapsed time measures local lookup plus
    /// synthetic lookup reply selection, never transport latency.
    ///
    /// Run with `cargo test -p xor-routing --release
    /// iterative_lookup_scale_probe -- --ignored --nocapture`.
    /// `XOR_ROUTING_LOOKUP_SCALE_NODES` and `XOR_ROUTING_LOOKUP_SCALE_KEYS`
    /// default to 1,024 and 64. The overlap metrics are observational upper
    /// bounds only; this probe deliberately defines no batching protocol.
    #[test]
    #[ignore = "manual deterministic iterative-lookup scale measurement"]
    fn iterative_lookup_scale_probe() {
        let node_count = scale_parameter("XOR_ROUTING_LOOKUP_SCALE_NODES", 1_024);
        let key_count = scale_parameter("XOR_ROUTING_LOOKUP_SCALE_KEYS", 64);
        assert!(node_count > K);
        assert!(key_count > 0 && key_count <= u16::MAX as usize);
        let peers = (0..node_count)
            .map(|index| probe_bytes("xor-routing/lookup-probe-peer/v1", index))
            .collect::<Vec<_>>();
        let local = peers[0];

        for topology in [
            ProbeTopology::Full,
            ProbeTopology::Ring,
            ProbeTopology::XorBuckets,
        ] {
            let build_started = Instant::now();
            let network = ProbeNetwork::new(topology, &peers);
            let build_elapsed = build_started.elapsed();
            for shared_prefix_bits in [0, 8, 16, 32, 240] {
                let targets = probe_targets(key_count, shared_prefix_bits);
                let started = Instant::now();
                let observations = targets
                    .into_iter()
                    .map(|target| (target, probe_lookup(&network, local, target)))
                    .collect::<Vec<_>>();
                let elapsed = started.elapsed();
                let requests = observations
                    .iter()
                    .map(|(_, observation)| observation.requests)
                    .sum::<usize>();
                let rounds = observations
                    .iter()
                    .map(|(_, observation)| observation.rounds)
                    .sum::<usize>();
                let contacted = observations
                    .iter()
                    .map(|(_, observation)| observation.contacted.clone())
                    .collect::<Vec<_>>();
                let first_batches = observations
                    .iter()
                    .map(|(_, observation)| observation.first_batch.clone())
                    .collect::<Vec<_>>();
                let mut prefix_sorted = observations.iter().collect::<Vec<_>>();
                prefix_sorted.sort_unstable_by_key(|(target, _)| *target);
                let prefix_sorted_contacted = prefix_sorted
                    .iter()
                    .map(|(_, observation)| observation.contacted.clone())
                    .collect::<Vec<_>>();
                let prefix_sorted_first_batches = prefix_sorted
                    .iter()
                    .map(|(_, observation)| observation.first_batch.clone())
                    .collect::<Vec<_>>();
                let mut contact_union = BTreeSet::new();
                for set in &contacted {
                    contact_union.extend(set.iter().copied());
                }
                let peer_contact_reuse_upper_bound =
                    1.0 - contact_union.len() as f64 / requests as f64;
                println!(
                    "iterative_lookup topology={} nodes={node_count} keys={key_count} shared_prefix_bits={shared_prefix_bits} topology_build_seconds={:.6} local_seconds={:.6} lookups_per_second={:.2} find_node_requests={} find_node_requests_per_second={:.2} requests_per_lookup={:.3} rounds={} rounds_per_lookup={:.3} contacted_peer_union={} peer_contact_reuse_upper_bound={peer_contact_reuse_upper_bound:.6} adjacent_contact_jaccard={:.6} adjacent_first_batch_jaccard={:.6} prefix_sorted_adjacent_contact_jaccard={:.6} prefix_sorted_adjacent_first_batch_jaccard={:.6}",
                    topology.name(),
                    build_elapsed.as_secs_f64(),
                    elapsed.as_secs_f64(),
                    key_count as f64 / elapsed.as_secs_f64(),
                    requests,
                    requests as f64 / elapsed.as_secs_f64(),
                    requests as f64 / key_count as f64,
                    rounds,
                    rounds as f64 / key_count as f64,
                    contact_union.len(),
                    adjacent_jaccard(&contacted),
                    adjacent_jaccard(&first_batches),
                    adjacent_jaccard(&prefix_sorted_contacted),
                    adjacent_jaccard(&prefix_sorted_first_batches),
                );
            }
        }
    }
}

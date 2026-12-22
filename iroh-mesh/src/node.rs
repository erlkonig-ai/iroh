//! [`Mesh`]: the protocol handler and the client operations of one node.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use tokio::sync::Semaphore;
use tracing::debug;
use xor_routing::{IterativeLookup, Params, PeerId};

use crate::contacts::{Contact, ContactStore};
use crate::lookup::MeshLookup;
use crate::scope::Scope;
use crate::table::PeerTable;
use crate::wire::{
    Entry, MAX_ENTRIES, MAX_RESPONSE_LEN, REQUEST_LEN, Request, Response, Status, WireError,
};
use crate::{MAX_LIFETIME, MESH_ALPN};

/// Stream reset code for a malformed or timed-out request.
const RESET_MALFORMED: u32 = 1;
/// Cooldown records kept at most; past it, new introductions are refused as busy.
const MAX_COOLDOWN_RECORDS: usize = 4096;

/// How a node takes part in the mesh.
#[derive(Clone, Debug)]
pub struct MeshConfig {
    /// The address realm the node accepts, keeps and hands on.
    pub scope: Scope,
    /// Whether the node answers INTRODUCE with a dial-back (a seed or a
    /// willing peer). Every node answers FIND_PEERS.
    pub accept_introductions: bool,
    /// How long a verification holds; at most [`MAX_LIFETIME`].
    pub verified_lifetime: Duration,
    /// XOR routing parameters; FIND_PEERS answers at most `k` (and at most 20).
    pub routing: Params,
    /// One dial's bound.
    pub dial_timeout: Duration,
    /// One request's bound, dial excluded.
    pub request_timeout: Duration,
    /// One dial-back's bound.
    pub dial_back_timeout: Duration,
    /// After a dial-back to a handle, further INTRODUCEs from it are refused for this long.
    pub introduce_cooldown: Duration,
    /// Dial-backs in flight at once, at most.
    pub max_dial_backs: usize,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            scope: Scope::Global,
            accept_introductions: false,
            verified_lifetime: MAX_LIFETIME,
            routing: Params::default(),
            dial_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            dial_back_timeout: Duration::from_secs(5),
            introduce_cooldown: Duration::from_secs(60),
            max_dial_backs: 8,
        }
    }
}

/// A failed mesh operation.
#[derive(Debug)]
pub enum MeshError {
    /// The dial failed.
    Connect(String),
    /// A dial or request ran out of time.
    Timeout,
    /// A stream failed.
    Stream(String),
    /// The peer's answer was malformed.
    Wire(WireError),
    /// The peer refused.
    Refused(Status),
    /// No route to the target was found.
    Unreachable,
    /// The introducer refused a rendezvous request.
    RendezvousRefused(crate::rendezvous::Status),
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MeshError::Connect(e) => write!(f, "dial failed: {e}"),
            MeshError::Timeout => write!(f, "timed out"),
            MeshError::Stream(e) => write!(f, "stream failed: {e}"),
            MeshError::Wire(e) => write!(f, "{e}"),
            MeshError::Refused(s) => write!(f, "refused: {s:?}"),
            MeshError::Unreachable => write!(f, "no route found"),
            MeshError::RendezvousRefused(s) => write!(f, "rendezvous refused: {s:?}"),
        }
    }
}

impl std::error::Error for MeshError {}

impl From<WireError> for MeshError {
    fn from(e: WireError) -> Self {
        MeshError::Wire(e)
    }
}

/// What an accepted introduction established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Introduced {
    /// The address the responder observed and dialled back.
    pub observed: SocketAddr,
    /// How long the responder keeps this node verified.
    pub remaining: Duration,
}

#[derive(Debug, Default)]
struct Introductions {
    last: HashMap<EndpointId, Instant>,
    in_flight: HashSet<EndpointId>,
}

#[derive(Debug)]
struct Inner {
    endpoint: Endpoint,
    lookup: MeshLookup,
    contacts: Arc<dyn ContactStore>,
    config: MeshConfig,
    table: Mutex<PeerTable>,
    introductions: Mutex<Introductions>,
    dial_backs: Arc<Semaphore>,
}

/// One mesh node: register it on the endpoint's router under [`MESH_ALPN`].
/// Clones share their state.
#[derive(Clone, Debug)]
pub struct Mesh {
    inner: Arc<Inner>,
}

/// The direct address of a connection's selected path, or of its first IP
/// path while none is selected.
pub fn direct_addr(conn: &Connection) -> Option<SocketAddr> {
    let paths = conn.paths();
    let mut first = None;
    for path in paths.iter() {
        if let TransportAddr::Ip(addr) = path.remote_addr() {
            if path.is_selected() {
                return Some(*addr);
            }
            first.get_or_insert(*addr);
        }
    }
    first
}

impl Mesh {
    /// A node on `endpoint`, which must dial through `lookup`. Saved contacts
    /// from `contacts` are loaded into `lookup` under its age limit.
    pub fn new(
        endpoint: Endpoint,
        lookup: MeshLookup,
        contacts: Arc<dyn ContactStore>,
        mut config: MeshConfig,
    ) -> Self {
        config.verified_lifetime = config.verified_lifetime.min(MAX_LIFETIME);
        lookup.load_saved(contacts.load(), SystemTime::now());
        let table = PeerTable::new(
            *endpoint.id().as_bytes(),
            config.routing,
            config.verified_lifetime,
        );
        let dial_backs = Arc::new(Semaphore::new(config.max_dial_backs));
        Self {
            inner: Arc::new(Inner {
                endpoint,
                lookup,
                contacts,
                config,
                table: Mutex::new(table),
                introductions: Mutex::default(),
                dial_backs,
            }),
        }
    }

    /// The node's endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.inner.endpoint
    }

    /// The node's address lookup.
    pub fn lookup(&self) -> &MeshLookup {
        &self.inner.lookup
    }

    /// The node's configuration.
    pub fn config(&self) -> &MeshConfig {
        &self.inner.config
    }

    /// `id` as this node holds it verified now.
    pub fn verified(&self, id: EndpointId) -> Option<Entry> {
        self.table().get(*id.as_bytes(), Instant::now())
    }

    /// Verified peers held now.
    pub fn verified_len(&self) -> usize {
        self.table().len(Instant::now())
    }

    fn table(&self) -> std::sync::MutexGuard<'_, PeerTable> {
        self.inner.table.lock().expect("peer table lock")
    }

    /// Dial `to` on `alpn` through the lookup. A dial that reaches the peer
    /// on a direct path in scope verifies it and is saved as a contact.
    pub async fn dial(
        &self,
        to: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<Connection, MeshError> {
        let conn = tokio::time::timeout(
            self.inner.config.dial_timeout,
            self.inner.endpoint.connect(to, alpn),
        )
        .await
        .map_err(|_| MeshError::Timeout)?
        .map_err(|e| MeshError::Connect(e.to_string()))?;
        self.note_dialed(&conn);
        Ok(conn)
    }

    fn note_dialed(&self, conn: &Connection) {
        let id = conn.remote_id();
        let Some(addr) = direct_addr(conn).and_then(|a| self.inner.config.scope.admit(a)) else {
            return;
        };
        self.table()
            .verify(*id.as_bytes(), vec![addr], Instant::now());
        let contact = Contact {
            id,
            addr,
            observed: SystemTime::now(),
        };
        self.inner.lookup.note_reached(contact.clone());
        self.inner.contacts.record(contact);
    }

    async fn request(
        &self,
        to: impl Into<EndpointAddr>,
        request: Request,
    ) -> Result<Response, MeshError> {
        let conn = self.dial(to, MESH_ALPN).await?;
        let exchange = async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| MeshError::Stream(e.to_string()))?;
            send.write_all(&request.encode())
                .await
                .map_err(|e| MeshError::Stream(e.to_string()))?;
            send.finish()
                .map_err(|e| MeshError::Stream(e.to_string()))?;
            recv.read_to_end(MAX_RESPONSE_LEN)
                .await
                .map_err(|e| MeshError::Stream(e.to_string()))
        };
        let body = tokio::time::timeout(self.inner.config.request_timeout, exchange).await;
        conn.close(VarInt::from_u32(0), b"done");
        let response = Response::decode(&body.map_err(|_| MeshError::Timeout)??)?;
        if response.op != request.op() {
            return Err(MeshError::Wire(WireError::Op));
        }
        Ok(response)
    }

    /// Ask `to` to dial this node back and keep it verified.
    pub async fn introduce(&self, to: impl Into<EndpointAddr>) -> Result<Introduced, MeshError> {
        let response = self.request(to, Request::Introduce).await?;
        if response.status != Status::Ok {
            return Err(MeshError::Refused(response.status));
        }
        match response.entries.as_slice() {
            [entry]
                if entry.id == *self.inner.endpoint.id().as_bytes() && entry.addrs.len() == 1 =>
            {
                Ok(Introduced {
                    observed: entry.addrs[0],
                    remaining: entry.remaining,
                })
            }
            _ => Err(MeshError::Wire(WireError::Count)),
        }
    }

    /// Ask `at` for its verified peers nearest `target`. Each in-scope answer
    /// becomes a referral in the lookup, for the lifetime the answer states;
    /// the in-scope answers are returned.
    pub async fn find_peers(
        &self,
        at: impl Into<EndpointAddr>,
        target: EndpointId,
    ) -> Result<Vec<Entry>, MeshError> {
        let response = self
            .request(at, Request::FindPeers(*target.as_bytes()))
            .await?;
        if response.status != Status::Ok {
            return Err(MeshError::Refused(response.status));
        }
        let now = Instant::now();
        let local = *self.inner.endpoint.id().as_bytes();
        let mut kept = Vec::new();
        for entry in response.entries {
            if entry.id == local {
                continue;
            }
            let addrs = self
                .inner
                .config
                .scope
                .admit_list(entry.addrs.iter().copied());
            if addrs.is_empty() {
                continue;
            }
            self.inner.lookup.refer(
                EndpointId::from_raw(entry.id),
                addrs.iter().copied(),
                entry.remaining,
                now,
            );
            kept.push(Entry { addrs, ..entry });
        }
        Ok(kept)
    }

    /// Reach `target` on `alpn`: directly if the lookup knows it, else by an
    /// iterative FIND_PEERS lookup seeded from pinned, saved and verified peers.
    pub async fn reach(&self, target: EndpointId, alpn: &[u8]) -> Result<Connection, MeshError> {
        let known = !self
            .inner
            .lookup
            .addrs(target, Instant::now(), SystemTime::now())
            .is_empty();
        let mut last = MeshError::Unreachable;
        if known {
            match self.dial(target, alpn).await {
                Ok(conn) => return Ok(conn),
                Err(e) => last = e,
            }
        }
        let local = *self.inner.endpoint.id().as_bytes();
        let key = *target.as_bytes();
        let mut seeds: Vec<PeerId> = self
            .inner
            .lookup
            .pinned()
            .into_iter()
            .chain(self.inner.lookup.saved(SystemTime::now()))
            .map(|id| *id.as_bytes())
            .collect();
        let k = self.inner.config.routing.k();
        seeds.extend(
            self.table()
                .closest(key, k, local, Instant::now())
                .into_iter()
                .map(|e| e.id),
        );
        seeds.retain(|s| *s != local && *s != key);
        seeds.sort_unstable();
        seeds.dedup();
        let mut lookup = IterativeLookup::with_params(local, key, seeds, self.inner.config.routing);
        while !lookup.is_finished() {
            let batch = lookup.next_batch();
            if batch.is_empty() {
                break;
            }
            for peer in batch {
                match self.find_peers(EndpointId::from_raw(peer), target).await {
                    Ok(entries) => {
                        let named = entries.iter().any(|e| e.id == key);
                        let candidates: Vec<PeerId> = entries
                            .iter()
                            .map(|e| e.id)
                            .filter(|id| *id != key)
                            .collect();
                        lookup.record_authenticated_response(
                            peer,
                            candidates,
                            self.table().routes_mut(),
                            Instant::now(),
                        );
                        if named {
                            match self.dial(target, alpn).await {
                                Ok(conn) => return Ok(conn),
                                Err(e) => last = e,
                            }
                        }
                    }
                    Err(e) => {
                        debug!(peer = %EndpointId::from_raw(peer).fmt_short(), "find_peers failed: {e}");
                        lookup.record_failure(
                            peer,
                            self.table().routes_mut(),
                            false,
                            Instant::now(),
                        );
                        last = e;
                    }
                }
            }
        }
        Err(last)
    }

    async fn serve(&self, conn: &Connection, mut send: SendStream, mut recv: RecvStream) {
        let body = tokio::time::timeout(
            self.inner.config.request_timeout,
            recv.read_to_end(REQUEST_LEN),
        )
        .await;
        let request = match body {
            Ok(Ok(body)) => Request::decode(&body),
            _ => Err(WireError::Length),
        };
        let request = match request {
            Ok(request) => request,
            Err(e) => {
                debug!("refusing request: {e}");
                send.reset(VarInt::from_u32(RESET_MALFORMED)).ok();
                return;
            }
        };
        let response = match request {
            Request::Introduce => self.serve_introduce(conn).await,
            Request::FindPeers(target) => self.serve_find_peers(conn.remote_id(), target),
        };
        let bytes = response.encode().expect("a node encodes its own answers");
        if send.write_all(&bytes).await.is_ok() {
            send.finish().ok();
            send.stopped().await.ok();
        }
    }

    fn serve_find_peers(&self, asker: EndpointId, target: [u8; 32]) -> Response {
        let limit = self.inner.config.routing.k().min(MAX_ENTRIES);
        let scope = self.inner.config.scope;
        let entries = self
            .table()
            .closest(target, limit, *asker.as_bytes(), Instant::now())
            .into_iter()
            .filter_map(|e| {
                let addrs = scope.admit_list(e.addrs.iter().copied());
                (!addrs.is_empty() && !e.remaining.is_zero()).then_some(Entry { addrs, ..e })
            })
            .collect();
        Response {
            op: Request::FindPeers(target).op(),
            status: Status::Ok,
            entries,
        }
    }

    async fn serve_introduce(&self, conn: &Connection) -> Response {
        let refuse = |status| Response {
            op: Request::Introduce.op(),
            status,
            entries: Vec::new(),
        };
        let config = &self.inner.config;
        if !config.accept_introductions {
            return refuse(Status::NotOffered);
        }
        let id = conn.remote_id();
        let Some(observed) = direct_addr(conn).and_then(|a| config.scope.admit(a)) else {
            return refuse(Status::Ineligible);
        };
        let now = Instant::now();
        let permit = {
            let mut intro = self.inner.introductions.lock().expect("introductions lock");
            if intro.in_flight.contains(&id) {
                return refuse(Status::Busy);
            }
            if intro
                .last
                .get(&id)
                .is_some_and(|last| now < *last + config.introduce_cooldown)
            {
                return refuse(Status::Cooldown);
            }
            if intro.last.len() >= MAX_COOLDOWN_RECORDS {
                let cooldown = config.introduce_cooldown;
                intro.last.retain(|_, last| now < *last + cooldown);
                if intro.last.len() >= MAX_COOLDOWN_RECORDS {
                    return refuse(Status::Busy);
                }
            }
            let Ok(permit) = self.inner.dial_backs.clone().try_acquire_owned() else {
                return refuse(Status::Busy);
            };
            intro.in_flight.insert(id);
            intro.last.insert(id, now);
            permit
        };
        let reached = self.dial_back(id, observed).await;
        drop(permit);
        self.inner
            .introductions
            .lock()
            .expect("introductions lock")
            .in_flight
            .remove(&id);
        if !reached {
            return refuse(Status::DialBackFailed);
        }
        let now = Instant::now();
        let mut table = self.table();
        if !table.verify(*id.as_bytes(), vec![observed], now) {
            return refuse(Status::Busy);
        }
        let entry = table.get(*id.as_bytes(), now).expect("just verified");
        Response {
            op: Request::Introduce.op(),
            status: Status::Ok,
            entries: vec![entry],
        }
    }

    /// Dial `id` at exactly `observed`; true if the handshake authenticated
    /// `id` on a direct path to `observed`.
    async fn dial_back(&self, id: EndpointId, observed: SocketAddr) -> bool {
        let addr = EndpointAddr::from_parts(id, [TransportAddr::Ip(observed)]);
        let dialled = tokio::time::timeout(
            self.inner.config.dial_back_timeout,
            self.inner.endpoint.connect(addr, MESH_ALPN),
        )
        .await;
        match dialled {
            Ok(Ok(conn)) => {
                let path = direct_addr(&conn).and_then(|a| self.inner.config.scope.admit(a));
                let reached = conn.remote_id() == id && path == Some(observed);
                conn.close(VarInt::from_u32(0), b"dial-back");
                reached
            }
            Ok(Err(e)) => {
                debug!(peer = %id.fmt_short(), %observed, "dial-back failed: {e}");
                false
            }
            Err(_) => {
                debug!(peer = %id.fmt_short(), %observed, "dial-back timed out");
                false
            }
        }
    }
}

impl ProtocolHandler for Mesh {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // A dial-back opens no stream; the accept loop ends when it closes.
        while let Ok((send, recv)) = connection.accept_bi().await {
            self.serve(&connection, send, recv).await;
        }
        Ok(())
    }
}

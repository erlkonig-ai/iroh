//! Rendezvous: a peer both sides already reach tells each the other's
//! observed address, so they dial each other at the same moment.
//!
//! Two endpoints behind NATs cannot dial each other cold: each NAT drops the
//! other's first packet, because nothing went out toward that address yet.
//! iroh's own hole punching runs inside an open connection, which without a
//! direct path is carried by a relay that forwards. Here no one forwards.
//! Instead:
//!
//! - A node that wants to be reachable REGISTERs with an introducer that
//!   accepts registrations, and keeps that connection open. The introducer
//!   holds it, with the address it observed the node at.
//! - A node that wants to reach a registered peer sends CONNECT(peer) to the
//!   introducer. The introducer first PUNCHes the peer over the held
//!   connection ("this node, at this observed address, is dialling you now"),
//!   then answers the requester with the peer's observed address.
//! - Both then dial: the peer dials the requester on [`RENDEZVOUS_ALPN`] (a
//!   punch connection that only opens its NAT and authenticates), the
//!   requester dials the peer on its application ALPN. Each side's outgoing
//!   packets open its own NAT for the other's, and QUIC's handshake
//!   retransmits carry the first packets that were dropped.
//!
//! The introducer carries no application data, ever: it only passes two
//! addresses. Once the direct connection exists, it needs nothing from the
//! introducer, and iroh's own NAT-traversal frames run inside it. This works
//! where each NAT keeps one outside mapping per socket for every destination
//! (endpoint-independent mapping). Where a NAT maps each destination
//! separately (symmetric NAT), the address the introducer observed is not
//! the one the peer would need, and the dial fails.
//!
//! # Wire, `/iroh-mesh/rendezvous/1`
//!
//! Requests run on their own bidirectional stream, request then response
//! then EOF, both read to the end and accepted only at their exact length.
//!
//! - Request: `op: u8`, `target: [u8; 32]` (all zero for REGISTER).
//! - Response: `op: u8`, `status: u8`, one address slot (the format of
//!   [`crate::wire`]): for REGISTER the registrant's observed address, for
//!   CONNECT the target's; all zero on a refusal.
//! - PUNCH, on a unidirectional stream the introducer opens on a held
//!   registration: `peer: [u8; 32]`, one address slot (the requester's
//!   observed address).

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use tracing::debug;

use crate::node::{MeshError, direct_addr};
use crate::scope::Scope;
use crate::wire::{ADDR_SLOT_LEN, WireError, decode_addr_slot, encode_addr_slot};

/// The rendezvous protocol's ALPN.
pub const RENDEZVOUS_ALPN: &[u8] = b"/iroh-mesh/rendezvous/1";

/// REGISTER: "hold this connection and pass me PUNCHes on it".
pub const OP_REGISTER: u8 = 0x01;
/// CONNECT: "tell this registered peer to dial me now, and tell me where it is".
pub const OP_CONNECT: u8 = 0x02;

/// Bytes in a request.
pub const REQUEST_LEN: usize = 1 + 32;
/// Bytes in a response.
pub const RESPONSE_LEN: usize = 2 + ADDR_SLOT_LEN;
/// Bytes in a PUNCH.
pub const PUNCH_LEN: usize = 32 + ADDR_SLOT_LEN;

/// Stream reset code for a malformed or timed-out request.
const RESET_MALFORMED: u32 = 1;

/// A rendezvous request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Hold the connection this arrives on, and pass PUNCHes on it.
    Register,
    /// Ask this registered peer to dial the requester now.
    Connect([u8; 32]),
}

impl Request {
    /// The request's operation byte.
    pub fn op(&self) -> u8 {
        match self {
            Request::Register => OP_REGISTER,
            Request::Connect(_) => OP_CONNECT,
        }
    }

    /// The request's bytes.
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut out = [0u8; REQUEST_LEN];
        out[0] = self.op();
        if let Request::Connect(target) = self {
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
            OP_REGISTER if target == [0u8; 32] => Ok(Request::Register),
            OP_REGISTER => Err(WireError::Padding),
            OP_CONNECT => Ok(Request::Connect(target)),
            _ => Err(WireError::Op),
        }
    }
}

/// A rendezvous response status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// Done; the response carries the address.
    Ok = 0,
    /// This node does not offer rendezvous.
    NotOffered = 1,
    /// The requester's observed address is out of this node's scope.
    Ineligible = 2,
    /// The target holds no registration here.
    NotRegistered = 3,
    /// The registration table is full.
    Busy = 4,
    /// The PUNCH could not be passed to the target.
    PushFailed = 5,
}

impl Status {
    fn from_byte(byte: u8) -> Result<Self, WireError> {
        Ok(match byte {
            0 => Status::Ok,
            1 => Status::NotOffered,
            2 => Status::Ineligible,
            3 => Status::NotRegistered,
            4 => Status::Busy,
            5 => Status::PushFailed,
            _ => return Err(WireError::Status),
        })
    }
}

/// A rendezvous response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response {
    /// The request's operation byte.
    pub op: u8,
    /// The outcome.
    pub status: Status,
    /// The observed address: present exactly when `status` is [`Status::Ok`].
    pub addr: Option<SocketAddr>,
}

impl Response {
    /// The response's bytes.
    pub fn encode(&self) -> Result<[u8; RESPONSE_LEN], WireError> {
        if (self.status == Status::Ok) != self.addr.is_some() {
            return Err(WireError::AddrCount);
        }
        let mut out = [0u8; RESPONSE_LEN];
        out[0] = self.op;
        out[1] = self.status as u8;
        out[2..].copy_from_slice(&encode_addr_slot(self.addr.as_ref())?);
        Ok(out)
    }

    /// A whole response stream body.
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        if body.len() != RESPONSE_LEN {
            return Err(WireError::Length);
        }
        let op = body[0];
        if op != OP_REGISTER && op != OP_CONNECT {
            return Err(WireError::Op);
        }
        let status = Status::from_byte(body[1])?;
        let addr = decode_addr_slot(&body[2..])?;
        if (status == Status::Ok) != addr.is_some() {
            return Err(WireError::AddrCount);
        }
        Ok(Response { op, status, addr })
    }
}

/// "This peer, at this address, is dialling you now."
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Punch {
    /// The requester's handle.
    pub peer: [u8; 32],
    /// The requester's observed address.
    pub addr: SocketAddr,
}

impl Punch {
    /// The PUNCH's bytes.
    pub fn encode(&self) -> Result<[u8; PUNCH_LEN], WireError> {
        let mut out = [0u8; PUNCH_LEN];
        out[..32].copy_from_slice(&self.peer);
        out[32..].copy_from_slice(&encode_addr_slot(Some(&self.addr))?);
        Ok(out)
    }

    /// A whole PUNCH stream body.
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        if body.len() != PUNCH_LEN {
            return Err(WireError::Length);
        }
        let mut peer = [0u8; 32];
        peer.copy_from_slice(&body[..32]);
        let addr = decode_addr_slot(&body[32..])?.ok_or(WireError::AddrCount)?;
        Ok(Punch { peer, addr })
    }
}

/// How a node takes part in rendezvous.
#[derive(Clone, Debug)]
pub struct RendezvousConfig {
    /// The address realm the node accepts and hands on.
    pub scope: Scope,
    /// Whether the node holds registrations and answers CONNECT (an
    /// introducer). Every node accepts punch connections.
    pub accept_registrations: bool,
    /// Registrations held at once, at most.
    pub max_registrations: usize,
    /// One request's bound, dial excluded.
    pub request_timeout: Duration,
    /// One dial's bound. A rendezvous dial keeps retrying the handshake for
    /// this long while the other side's first packets open the way.
    pub dial_timeout: Duration,
}

impl Default for RendezvousConfig {
    fn default() -> Self {
        Self {
            scope: Scope::Global,
            accept_registrations: false,
            max_registrations: 1024,
            request_timeout: Duration::from_secs(10),
            dial_timeout: Duration::from_secs(15),
        }
    }
}

#[derive(Debug)]
struct Held {
    conn: Connection,
    observed: SocketAddr,
}

#[derive(Debug)]
struct Inner {
    endpoint: Endpoint,
    config: RendezvousConfig,
    held: Mutex<HashMap<EndpointId, Held>>,
}

/// One node's rendezvous: register it on the endpoint's router under
/// [`RENDEZVOUS_ALPN`]. Clones share their state.
#[derive(Clone, Debug)]
pub struct Rendezvous {
    inner: Arc<Inner>,
}

/// A held registration. Dropping it closes the connection, and the
/// introducer forgets it.
#[derive(Debug)]
pub struct Registration {
    /// The address the introducer observed this node at.
    pub observed: SocketAddr,
    conn: Connection,
    punched: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Registration {
    /// Punch connections this node completed for PUNCHes on this registration.
    pub fn punched(&self) -> usize {
        self.punched.load(Ordering::SeqCst)
    }

    /// Waits until the held registration connection closes.
    pub async fn closed(&self) {
        self.conn.closed().await;
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.task.abort();
        self.conn.close(VarInt::from_u32(0), b"unregistered");
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl Rendezvous {
    /// Rendezvous for the node on `endpoint`.
    pub fn new(endpoint: Endpoint, config: RendezvousConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                endpoint,
                config,
                held: Mutex::default(),
            }),
        }
    }

    /// Registrations this node holds now.
    pub fn registered_len(&self) -> usize {
        self.held().len()
    }

    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<EndpointId, Held>> {
        self.inner.held.lock().expect("registrations lock")
    }

    async fn dial(
        &self,
        to: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<Connection, MeshError> {
        tokio::time::timeout(
            self.inner.config.dial_timeout,
            self.inner.endpoint.connect(to, alpn),
        )
        .await
        .map_err(|_| MeshError::Timeout)?
        .map_err(|e| MeshError::Connect(e.to_string()))
    }

    async fn exchange(&self, conn: &Connection, request: Request) -> Result<Response, MeshError> {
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
            recv.read_to_end(RESPONSE_LEN)
                .await
                .map_err(|e| MeshError::Stream(e.to_string()))
        };
        let body = tokio::time::timeout(self.inner.config.request_timeout, exchange)
            .await
            .map_err(|_| MeshError::Timeout)??;
        let response = Response::decode(&body)?;
        if response.op != request.op() {
            return Err(MeshError::Wire(WireError::Op));
        }
        if response.status != Status::Ok {
            return Err(MeshError::RendezvousRefused(response.status));
        }
        Ok(response)
    }

    /// Register with `introducer` and keep the registration open. PUNCHes
    /// that arrive on it are answered with a punch connection to the named
    /// peer at the named address.
    pub async fn register(
        &self,
        introducer: impl Into<EndpointAddr>,
    ) -> Result<Registration, MeshError> {
        let conn = self.dial(introducer, RENDEZVOUS_ALPN).await?;
        let response = match self.exchange(&conn, Request::Register).await {
            Ok(response) => response,
            Err(e) => {
                conn.close(VarInt::from_u32(0), b"refused");
                return Err(e);
            }
        };
        let observed = response.addr.expect("an Ok response carries its address");
        let punched = Arc::new(AtomicUsize::new(0));
        let task = {
            let this = self.clone();
            let conn = conn.clone();
            let punched = punched.clone();
            tokio::spawn(async move {
                while let Ok(recv) = conn.accept_uni().await {
                    let this = this.clone();
                    let punched = punched.clone();
                    tokio::spawn(async move {
                        if let Some(punch) = this.read_punch(recv).await
                            && this.punch(punch).await
                        {
                            punched.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
            })
        };
        Ok(Registration {
            observed,
            conn,
            punched,
            task,
        })
    }

    async fn read_punch(&self, mut recv: RecvStream) -> Option<Punch> {
        let body = tokio::time::timeout(
            self.inner.config.request_timeout,
            recv.read_to_end(PUNCH_LEN),
        )
        .await;
        match body {
            Ok(Ok(body)) => match Punch::decode(&body) {
                Ok(punch) => Some(punch),
                Err(e) => {
                    debug!("ignoring malformed punch: {e}");
                    None
                }
            },
            _ => {
                debug!("ignoring unreadable punch");
                None
            }
        }
    }

    /// Dial the PUNCH's peer at its address; true if the handshake
    /// authenticated that peer.
    async fn punch(&self, punch: Punch) -> bool {
        let Some(addr) = self.inner.config.scope.admit(punch.addr) else {
            debug!(addr = %punch.addr, "punch address out of scope");
            return false;
        };
        let peer = EndpointId::from_raw(punch.peer);
        let to = EndpointAddr::from_parts(peer, [TransportAddr::Ip(addr)]);
        match self.dial(to, RENDEZVOUS_ALPN).await {
            Ok(conn) => {
                let reached = conn.remote_id() == peer;
                conn.close(VarInt::from_u32(0), b"punched");
                reached
            }
            Err(e) => {
                debug!(peer = %peer.fmt_short(), %addr, "punch failed: {e}");
                false
            }
        }
    }

    /// Ask `introducer` to introduce this node to `target`: the introducer
    /// passes the target this node's observed address and tells it to dial
    /// now, then answers with the target's observed address, which this
    /// returns once it is in scope. Dial it at once; [`Self::connect_via`]
    /// does both.
    pub async fn ask(
        &self,
        introducer: impl Into<EndpointAddr>,
        target: EndpointId,
    ) -> Result<SocketAddr, MeshError> {
        let conn = self.dial(introducer, RENDEZVOUS_ALPN).await?;
        let response = self
            .exchange(&conn, Request::Connect(*target.as_bytes()))
            .await;
        conn.close(VarInt::from_u32(0), b"done");
        response?
            .addr
            .and_then(|a| self.inner.config.scope.admit(a))
            .ok_or(MeshError::Unreachable)
    }

    /// Reach `target`, registered with `introducer`, on `alpn`: [`Self::ask`],
    /// then dial the target at its observed address. The connection is
    /// direct; the introducer carries none of it.
    pub async fn connect_via(
        &self,
        introducer: impl Into<EndpointAddr>,
        target: EndpointId,
        alpn: &[u8],
    ) -> Result<Connection, MeshError> {
        let addr = self.ask(introducer, target).await?;
        let to = EndpointAddr::from_parts(target, [TransportAddr::Ip(addr)]);
        self.dial(to, alpn).await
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
                debug!("refusing rendezvous request: {e}");
                send.reset(VarInt::from_u32(RESET_MALFORMED)).ok();
                return;
            }
        };
        let (status, addr) = match self.answer(conn, request).await {
            Ok(addr) => (Status::Ok, Some(addr)),
            Err(status) => (status, None),
        };
        let response = Response {
            op: request.op(),
            status,
            addr,
        };
        let bytes = response.encode().expect("a node encodes its own answers");
        if send.write_all(&bytes).await.is_ok() {
            send.finish().ok();
            send.stopped().await.ok();
        }
    }

    async fn answer(&self, conn: &Connection, request: Request) -> Result<SocketAddr, Status> {
        let config = &self.inner.config;
        if !config.accept_registrations {
            return Err(Status::NotOffered);
        }
        let id = conn.remote_id();
        let observed = direct_addr(conn)
            .and_then(|a| config.scope.admit(a))
            .ok_or(Status::Ineligible)?;
        match request {
            Request::Register => {
                let mut held = self.held();
                if !held.contains_key(&id) && held.len() >= config.max_registrations {
                    return Err(Status::Busy);
                }
                held.insert(
                    id,
                    Held {
                        conn: conn.clone(),
                        observed,
                    },
                );
                Ok(observed)
            }
            Request::Connect(target) => {
                let target = EndpointId::from_raw(target);
                if target == id {
                    return Err(Status::NotRegistered);
                }
                let (held, target_addr) = {
                    let held = self.held();
                    let entry = held.get(&target).ok_or(Status::NotRegistered)?;
                    (entry.conn.clone(), entry.observed)
                };
                let punch = Punch {
                    peer: *id.as_bytes(),
                    addr: observed,
                };
                if !self.push(&held, punch).await {
                    self.forget(target, &held);
                    return Err(Status::PushFailed);
                }
                Ok(target_addr)
            }
        }
    }

    async fn push(&self, held: &Connection, punch: Punch) -> bool {
        let bytes = punch.encode().expect("observed addresses carry a port");
        let pushed = async {
            let mut send = held.open_uni().await.ok()?;
            send.write_all(&bytes).await.ok()?;
            send.finish().ok()?;
            Some(())
        };
        matches!(
            tokio::time::timeout(self.inner.config.request_timeout, pushed).await,
            Ok(Some(()))
        )
    }

    /// Forget `id`'s registration if it is still the one on `conn`.
    fn forget(&self, id: EndpointId, conn: &Connection) {
        let mut held = self.held();
        if held
            .get(&id)
            .is_some_and(|h| h.conn.stable_id() == conn.stable_id())
        {
            held.remove(&id);
        }
    }
}

impl ProtocolHandler for Rendezvous {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // A punch connection opens no stream; a registration keeps its
        // connection open, and is forgotten when it closes.
        while let Ok((send, recv)) = connection.accept_bi().await {
            self.serve(&connection, send, recv).await;
        }
        self.forget(connection.remote_id(), &connection);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    #[test]
    fn requests_round_trip_at_fixed_width() {
        for request in [Request::Register, Request::Connect([7; 32])] {
            let bytes = request.encode();
            assert_eq!(bytes.len(), REQUEST_LEN);
            assert_eq!(Request::decode(&bytes), Ok(request));
        }
        let mut padded = Request::Register.encode();
        padded[5] = 1;
        assert_eq!(Request::decode(&padded), Err(WireError::Padding));
        let mut op = Request::Register.encode();
        op[0] = 9;
        assert_eq!(Request::decode(&op), Err(WireError::Op));
        assert_eq!(
            Request::decode(&[OP_REGISTER; REQUEST_LEN + 1]),
            Err(WireError::Length)
        );
    }

    #[test]
    fn responses_carry_an_address_exactly_when_ok() {
        for (status, addr) in [
            (Status::Ok, Some(at("8.8.8.8:4433"))),
            (Status::Ok, Some(at("[2606:4700::1]:443"))),
            (Status::NotRegistered, None),
            (Status::PushFailed, None),
        ] {
            let response = Response {
                op: OP_CONNECT,
                status,
                addr,
            };
            let bytes = response.encode().unwrap();
            assert_eq!(Response::decode(&bytes), Ok(response));
        }
        let mismatched = Response {
            op: OP_REGISTER,
            status: Status::Busy,
            addr: Some(at("8.8.8.8:1")),
        };
        assert_eq!(mismatched.encode(), Err(WireError::AddrCount));
        let mut bytes = Response {
            op: OP_REGISTER,
            status: Status::Ok,
            addr: Some(at("8.8.8.8:1")),
        }
        .encode()
        .unwrap();
        bytes[1] = Status::Busy as u8;
        assert_eq!(Response::decode(&bytes), Err(WireError::AddrCount));
        bytes[1] = 9;
        assert_eq!(Response::decode(&bytes), Err(WireError::Status));
        assert_eq!(Response::decode(&bytes[..5]), Err(WireError::Length));
    }

    #[test]
    fn punches_round_trip_and_need_an_address() {
        let punch = Punch {
            peer: [3; 32],
            addr: at("1.2.3.4:5678"),
        };
        let bytes = punch.encode().unwrap();
        assert_eq!(Punch::decode(&bytes), Ok(punch));
        let mut empty = bytes;
        empty[32..].fill(0);
        assert_eq!(Punch::decode(&empty), Err(WireError::AddrCount));
        let mut port = bytes;
        port[32 + 17] = 0;
        port[32 + 18] = 0;
        assert_eq!(Punch::decode(&port), Err(WireError::Port));
        assert_eq!(
            Punch {
                peer: [3; 32],
                addr: at("1.2.3.4:0")
            }
            .encode(),
            Err(WireError::Port)
        );
    }
}

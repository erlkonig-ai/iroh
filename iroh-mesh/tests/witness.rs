//! The witness: a seed and generic peers on loopback, iroh-mesh only, with a
//! toy echo ALPN, plus the controls.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, EndpointId, MlDsa44SecretKey, TransportAddr};
use iroh_mesh::wire::Status;
use iroh_mesh::{
    ContactStore, FileContactStore, Invite, MESH_ALPN, Mesh, MeshConfig, MeshError, MeshLookup,
    NoContacts, Scope, handle_hex,
};

const ECHO_ALPN: &[u8] = b"/iroh-mesh-test/echo/1";

/// An ordinary (non-mesh) lookup with a script: for one handle it gives one
/// address at its first resolve and nothing after. With `hold`, that first
/// run stays in flight after the address, as a slow or streaming source's would.
#[derive(Debug, Clone)]
struct Scripted {
    id: EndpointId,
    /// `None`: the first run gives nothing and stays in flight.
    addr: Option<SocketAddr>,
    hold: bool,
    given: Arc<std::sync::atomic::AtomicBool>,
}

impl Scripted {
    fn new(id: EndpointId, addr: SocketAddr, hold: bool) -> Self {
        Self {
            id,
            addr: Some(addr),
            hold,
            given: Arc::default(),
        }
    }
}

impl Scripted {
    /// A source that never vouches for anything, and whose first run never ends.
    fn silent(id: EndpointId) -> Self {
        Self {
            id,
            addr: None,
            hold: true,
            given: Arc::default(),
        }
    }
}

impl iroh::address_lookup::AddressLookup for Scripted {
    fn resolve(
        &self,
        endpoint_id: EndpointId,
    ) -> Option<
        n0_future::boxed::BoxStream<
            Result<iroh::address_lookup::Item, iroh::address_lookup::Error>,
        >,
    > {
        use n0_future::StreamExt;
        if endpoint_id != self.id || self.given.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        let Some(addr) = self.addr else {
            return Some(Box::pin(n0_future::stream::pending()));
        };
        let info = iroh::address_lookup::EndpointInfo::new(self.id).with_ip_addrs(vec![addr]);
        let item = iroh::address_lookup::Item::new(info, "scripted", None);
        let once = n0_future::stream::iter([Ok(item)]);
        if self.hold {
            Some(Box::pin(once.chain(n0_future::stream::pending())))
        } else {
            Some(Box::pin(once))
        }
    }
}

/// Echoes one stream back.
#[derive(Debug, Clone)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let data = recv
                .read_to_end(1024)
                .await
                .map_err(AcceptError::from_err)?;
            send.write_all(&data).await.map_err(AcceptError::from_err)?;
            send.finish().map_err(AcceptError::from_err)?;
        }
        Ok(())
    }
}

async fn echo(conn: &Connection, text: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.expect("open echo stream");
    send.write_all(text).await.expect("write echo");
    send.finish().expect("finish echo");
    recv.read_to_end(1024).await.expect("read echo")
}

fn v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn v6() -> SocketAddr {
    "[::1]:0".parse().unwrap()
}

struct Spec {
    byte: u8,
    binds: Vec<SocketAddr>,
    willing: bool,
    scope: Scope,
    lifetime: Duration,
    max_dial_backs: usize,
    contacts: Option<PathBuf>,
    extra: Option<Scripted>,
}

impl Spec {
    fn new(byte: u8) -> Self {
        Self {
            byte,
            binds: vec![v4()],
            willing: false,
            scope: Scope::Loopback,
            lifetime: iroh_mesh::MAX_LIFETIME,
            max_dial_backs: 8,
            contacts: None,
            extra: None,
        }
    }
    fn willing(mut self) -> Self {
        self.willing = true;
        self
    }
    fn binds(mut self, binds: &[SocketAddr]) -> Self {
        self.binds = binds.to_vec();
        self
    }
    fn scope(mut self, scope: Scope) -> Self {
        self.scope = scope;
        self
    }
    fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }
    fn max_dial_backs(mut self, n: usize) -> Self {
        self.max_dial_backs = n;
        self
    }
    fn extra(mut self, lookup: Scripted) -> Self {
        self.extra = Some(lookup);
        self
    }
    fn contacts(mut self, path: &PathBuf) -> Self {
        self.contacts = Some(path.clone());
        self
    }
}

struct Node {
    mesh: Mesh,
    router: Router,
}

fn key(byte: u8) -> MlDsa44SecretKey {
    MlDsa44SecretKey::from_seed(&[byte; 32]).expect("ML-DSA-44 seed")
}

async fn node(spec: Spec) -> Node {
    let lookup = MeshLookup::default();
    let mut builder = iroh_mesh::endpoint_builder(key(spec.byte), &lookup).clear_ip_transports();
    if let Some(extra) = spec.extra.clone() {
        builder = builder.address_lookup(extra);
    }
    for bind in &spec.binds {
        builder = builder.bind_addr(*bind).expect("bind address");
    }
    let endpoint = builder.bind().await.expect("bind");
    let contacts: Arc<dyn ContactStore> = match &spec.contacts {
        Some(path) => Arc::new(FileContactStore::new(path)),
        None => Arc::new(NoContacts),
    };
    let config = MeshConfig {
        scope: spec.scope,
        accept_introductions: spec.willing,
        verified_lifetime: spec.lifetime,
        dial_timeout: Duration::from_secs(3),
        request_timeout: Duration::from_secs(8),
        dial_back_timeout: Duration::from_secs(3),
        max_dial_backs: spec.max_dial_backs,
        ..MeshConfig::default()
    };
    let mesh = Mesh::new(endpoint.clone(), lookup, contacts, config);
    let router = Router::builder(endpoint)
        .accept(MESH_ALPN, mesh.clone())
        .accept(ECHO_ALPN, Echo)
        .spawn();
    Node { mesh, router }
}

impl Node {
    fn id(&self) -> EndpointId {
        self.mesh.endpoint().id()
    }
    fn sockets(&self) -> Vec<SocketAddr> {
        self.mesh.endpoint().bound_sockets()
    }
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::from_parts(self.id(), self.sockets().into_iter().map(TransportAddr::Ip))
    }
    fn invite(&self) -> Invite {
        Invite {
            id: self.id(),
            addrs: self.sockets(),
        }
    }
    async fn shutdown(self) {
        self.router.shutdown().await.expect("router shutdown");
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("iroh-mesh-witness-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    if path.exists() {
        std::fs::remove_file(&path).unwrap();
    }
    path
}

fn saved_handles(path: &PathBuf) -> Vec<String> {
    FileContactStore::new(path)
        .load()
        .into_iter()
        .map(|c| handle_hex(&c.id))
        .collect()
}

const T: Duration = Duration::from_secs(60);

async fn within<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    tokio::time::timeout(T, fut)
        .await
        .unwrap_or_else(|_| panic!("{what} did not end within {T:?}"))
}

/// A newcomer that knows only the seed reaches a willing peer that introduced
/// itself to the seed, and saves both after dialling them directly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newcomer_reaches_a_willing_peer_through_the_seed() {
    let a = node(Spec::new(0x11).willing().binds(&[v4(), v6()])).await;
    let c = node(Spec::new(0x12).willing()).await;
    let saved = scratch("newcomer");
    let b = node(Spec::new(0x13).contacts(&saved)).await;

    let introduced = within("introduce", c.mesh.introduce(a.addr()))
        .await
        .expect("C introduced to A");
    assert_eq!(
        vec![introduced.observed],
        c.sockets(),
        "A dialled C back where it observed it"
    );
    assert!(introduced.remaining > Duration::from_secs(590));
    assert!(a.mesh.verified(c.id()).is_some(), "A keeps C verified");

    b.mesh.lookup().pin(a.id(), a.sockets());
    let conn = within("reach", b.mesh.reach(c.id(), ECHO_ALPN))
        .await
        .expect("B reached C");
    assert_eq!(conn.remote_id(), c.id());
    assert_eq!(within("echo", echo(&conn, b"hello")).await, b"hello");
    assert!(
        b.mesh.lookup().referral(c.id(), Instant::now()).is_some(),
        "C came as A's referral"
    );
    assert!(b.mesh.verified(c.id()).is_some(), "B's own dial verified C");
    let mut handles = saved_handles(&saved);
    handles.sort();
    let mut expected = vec![handle_hex(&a.id()), handle_hex(&c.id())];
    expected.sort();
    assert_eq!(handles, expected, "B saved exactly the peers it dialled");

    for n in [a, b, c] {
        n.shutdown().await;
    }
}

/// B restarts with the seed down and reaches C through M, a peer it saved on
/// its first run; C itself was never saved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_with_the_seed_down_b_reaches_c_through_saved_peer_m() {
    let a = node(Spec::new(0x21).willing()).await;
    let m = node(Spec::new(0x22).willing()).await;
    let c = node(Spec::new(0x23).willing()).await;
    within("C to A", c.mesh.introduce(a.addr()))
        .await
        .expect("C introduced to A");
    within("C to M", c.mesh.introduce(m.addr()))
        .await
        .expect("C introduced to M");
    within("M to A", m.mesh.introduce(a.addr()))
        .await
        .expect("M introduced to A");

    let saved = scratch("restart");
    let b = node(Spec::new(0x24).contacts(&saved)).await;
    b.mesh.lookup().pin(a.id(), a.sockets());
    let to_m = within("reach M", b.mesh.reach(m.id(), ECHO_ALPN))
        .await
        .expect("B reached M");
    assert_eq!(within("echo M", echo(&to_m, b"m")).await, b"m");
    drop(to_m);
    let handles = saved_handles(&saved);
    assert!(handles.contains(&handle_hex(&m.id())), "M saved");
    assert!(
        !handles.contains(&handle_hex(&c.id())),
        "C withheld from the saved list"
    );
    b.shutdown().await;
    a.shutdown().await;

    let b = node(Spec::new(0x24).contacts(&saved)).await;
    assert!(
        b.mesh.lookup().pinned().is_empty(),
        "nothing pinned on the second run"
    );
    let conn = within("reach C", b.mesh.reach(c.id(), ECHO_ALPN))
        .await
        .expect("B reached C via M");
    assert_eq!(within("echo C", echo(&conn, b"c")).await, b"c");
    assert!(
        b.mesh.lookup().referral(c.id(), Instant::now()).is_some(),
        "C came as M's referral"
    );

    for n in [b, m, c] {
        n.shutdown().await;
    }
}

/// A cold invite naming M reaches C, with no seed at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cold_invite_naming_m_reaches_c_with_the_seed_down() {
    let m = node(Spec::new(0x31).willing()).await;
    let c = node(Spec::new(0x32)).await;
    within("C to M", c.mesh.introduce(m.addr()))
        .await
        .expect("C introduced to M");

    let b = node(Spec::new(0x33)).await;
    let invite: Invite = m.invite().to_string().parse().expect("invite parses");
    b.mesh.lookup().pin(invite.id, invite.addrs);
    let conn = within("reach C", b.mesh.reach(c.id(), ECHO_ALPN))
        .await
        .expect("B reached C");
    assert_eq!(within("echo", echo(&conn, b"cold")).await, b"cold");

    for n in [b, m, c] {
        n.shutdown().await;
    }
}

/// C is on IPv6 only, B on IPv4 only: B holds C's referral, and its dial fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unroutable_referral_is_held_and_its_dial_fails() {
    let a = node(Spec::new(0x41).willing().binds(&[v4(), v6()])).await;
    let c = node(Spec::new(0x42).binds(&[v6()])).await;
    let introduced = within("C to A", c.mesh.introduce(a.addr()))
        .await
        .expect("C introduced over IPv6");
    assert!(introduced.observed.is_ipv6());

    let b = node(Spec::new(0x43).binds(&[v4()])).await;
    b.mesh.lookup().pin(a.id(), a.sockets());
    let entries = within("find", b.mesh.find_peers(a.id(), c.id()))
        .await
        .expect("A answered");
    assert_eq!(entries.len(), 1);
    let (held, _) = b
        .mesh
        .lookup()
        .referral(c.id(), Instant::now())
        .expect("B holds the candidate");
    assert_eq!(held, c.sockets());
    let reached = within("reach", b.mesh.reach(c.id(), ECHO_ALPN)).await;
    assert!(
        reached.is_err(),
        "an IPv4-only node cannot dial an IPv6-only peer"
    );
    assert!(b.mesh.verified(c.id()).is_none());

    for n in [a, b, c] {
        n.shutdown().await;
    }
}

/// Scope refusal, on both sides: a global-scope seed refuses a loopback
/// requester, and a global-scope receiver keeps no loopback referral.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_refusal() {
    let global_seed = node(Spec::new(0x51).willing().scope(Scope::Global)).await;
    let c = node(Spec::new(0x52)).await;
    let refused = within("introduce", c.mesh.introduce(global_seed.addr())).await;
    assert!(
        matches!(refused, Err(MeshError::Refused(Status::Ineligible))),
        "{refused:?}"
    );
    assert_eq!(global_seed.mesh.verified_len(), 0);

    let loopback_seed = node(Spec::new(0x53).willing()).await;
    within("introduce", c.mesh.introduce(loopback_seed.addr()))
        .await
        .expect("in loopback scope");
    let b = node(Spec::new(0x54).scope(Scope::Global)).await;
    let entries = within("find", b.mesh.find_peers(loopback_seed.addr(), c.id()))
        .await
        .expect("answered");
    assert!(
        entries.is_empty(),
        "a global-scope receiver drops loopback addresses"
    );
    assert!(b.mesh.lookup().referral(c.id(), Instant::now()).is_none());

    for n in [global_seed, loopback_seed, b, c] {
        n.shutdown().await;
    }
}

/// Introductions are offered only by willing nodes, once per cooldown, and
/// within the global dial-back cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn introductions_are_opt_in_cooled_down_and_capped() {
    let unwilling = node(Spec::new(0x61)).await;
    let a = node(Spec::new(0x62).willing()).await;
    let capped = node(Spec::new(0x63).willing().max_dial_backs(0)).await;
    let c = node(Spec::new(0x64)).await;

    let r = within("unwilling", c.mesh.introduce(unwilling.addr())).await;
    assert!(
        matches!(r, Err(MeshError::Refused(Status::NotOffered))),
        "{r:?}"
    );
    within("first", c.mesh.introduce(a.addr()))
        .await
        .expect("first introduction");
    let r = within("again", c.mesh.introduce(a.addr())).await;
    assert!(
        matches!(r, Err(MeshError::Refused(Status::Cooldown))),
        "{r:?}"
    );
    let r = within("capped", c.mesh.introduce(capped.addr())).await;
    assert!(matches!(r, Err(MeshError::Refused(Status::Busy))), "{r:?}");
    assert_eq!(capped.mesh.verified_len(), 0);

    for n in [unwilling, a, capped, c] {
        n.shutdown().await;
    }
}

/// A verification ends its lifetime after it was made: re-reading the
/// referral states a shrinking remainder, and after it nothing is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rereading_a_referral_never_renews_it() {
    let lifetime = Duration::from_secs(4);
    let a = node(Spec::new(0x71).willing().lifetime(lifetime)).await;
    let c = node(Spec::new(0x72)).await;
    let b = node(Spec::new(0x73)).await;
    let introduced = within("introduce", c.mesh.introduce(a.addr()))
        .await
        .expect("introduced");
    let verified_by = Instant::now();
    assert!(introduced.remaining <= lifetime);

    let first = within("find 1", b.mesh.find_peers(a.addr(), c.id()))
        .await
        .expect("answer 1");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = within("find 2", b.mesh.find_peers(a.addr(), c.id()))
        .await
        .expect("answer 2");
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert!(
        second[0].remaining < first[0].remaining,
        "{second:?} after {first:?}"
    );
    let (_, left) = b.mesh.lookup().referral(c.id(), Instant::now()).unwrap();
    assert!(left <= lifetime.saturating_sub(verified_by.elapsed()) + Duration::from_millis(50));

    tokio::time::sleep(lifetime.saturating_sub(verified_by.elapsed()) + Duration::from_millis(200))
        .await;
    let after = within("find 3", b.mesh.find_peers(a.addr(), c.id()))
        .await
        .expect("answer 3");
    assert!(after.is_empty(), "an ended verification is not answered");
    assert!(a.mesh.verified(c.id()).is_none());
    assert!(b.mesh.lookup().referral(c.id(), Instant::now()).is_none());

    for n in [a, b, c] {
        n.shutdown().await;
    }
}

/// Expiry is judged where the transport selects a dial address. B learns a
/// referral for C, and a dial through it puts the address into B's transport
/// cache without ever opening the route (C is down). The referral expires
/// while B's state for C is still warm, and C returns at exactly that address.
/// The next dial must not select the referral-only address. The same address
/// still works when pinned independently, and a route B's own dial opened
/// survives the referral, as does the connection already open on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_referral_is_not_dialled_at_first_use() {
    let gone = node(Spec::new(0x81)).await;
    let c_id = gone.id();
    let address = gone.sockets()[0];
    gone.shutdown().await;
    let b = node(Spec::new(0x82)).await;

    // Referred while C is down: the dial fails, and B's transport now holds
    // the address, never opened. Await the whole dial so no attempt is still
    // running when C returns.
    let referred_at = Instant::now();
    b.mesh
        .lookup()
        .refer(c_id, [address], Duration::from_secs(2), referred_at);
    let down = tokio::time::timeout(
        Duration::from_secs(45),
        b.mesh.endpoint().connect(c_id, ECHO_ALPN),
    )
    .await
    .expect("a dial to a closed socket ends");
    assert!(down.is_err(), "nothing listens at the referred address yet");

    // The referral expires; C returns at the same socket.
    let expiry = Duration::from_secs(2).saturating_sub(referred_at.elapsed());
    tokio::time::sleep(expiry + Duration::from_millis(100)).await;
    assert!(
        b.mesh.lookup().referral(c_id, Instant::now()).is_none(),
        "the referral has expired"
    );
    assert!(
        b.mesh
            .lookup()
            .addrs(c_id, Instant::now(), std::time::SystemTime::now())
            .is_empty()
    );
    let c = node(Spec::new(0x81).binds(&[address])).await;
    assert_eq!(c.id(), c_id);

    let stale = tokio::time::timeout(
        Duration::from_secs(5),
        b.mesh.endpoint().connect(c_id, ECHO_ALPN),
    )
    .await;
    assert!(
        !matches!(stale, Ok(Ok(_))),
        "the dial selected an expired referral's address from the transport cache"
    );

    // Control: the same address, pinned independently, reaches C.
    b.mesh.lookup().pin(c_id, [address]);
    let conn = within("pinned", b.mesh.dial(c_id, ECHO_ALPN))
        .await
        .expect("a pinned address answers");
    assert_eq!(within("echo", echo(&conn, b"pinned")).await, b"pinned");
    b.mesh.lookup().pin(c_id, []);

    // B's own authenticated dial saved and verified C there: that route
    // survives without pin or referral, and the open connection stays usable.
    assert!(b.mesh.verified(c_id).is_some());
    let again = within("verified", b.mesh.dial(c_id, ECHO_ALPN))
        .await
        .expect("a verified route answers");
    assert_eq!(
        within("echo again", echo(&again, b"verified")).await,
        b"verified"
    );
    assert_eq!(within("echo open", echo(&conn, b"open")).await, b"open");

    for n in [b, c] {
        n.shutdown().await;
    }
}

/// An address carries no identity: a dial to C's address under another
/// handle fails in TLS, and nothing is verified or saved for either handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_authenticates_the_handle_not_the_address() {
    let c = node(Spec::new(0xa1)).await;
    let saved = scratch("impostor");
    let b = node(Spec::new(0xa2).contacts(&saved)).await;
    let other = EndpointId::from_raw([0xee; 32]);
    b.mesh.lookup().pin(other, c.sockets());
    let r = within("dial", b.mesh.dial(other, ECHO_ALPN)).await;
    assert!(r.is_err(), "C answered for a handle that is not its own");
    assert!(b.mesh.verified(other).is_none());
    assert!(b.mesh.verified(c.id()).is_none());
    assert!(saved_handles(&saved).is_empty());

    for n in [b, c] {
        n.shutdown().await;
    }
}

/// Overlapping dials: a first dial's lookup run gave an address and is still
/// in flight when a second dial starts. The second dial keeps that address,
/// although it never opened, because the run that gave it has not ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_from_a_lookup_run_still_in_flight_stands_for_the_next_dial() {
    let gone = node(Spec::new(0xb1)).await;
    let (id, address) = (gone.id(), gone.sockets()[0]);
    gone.shutdown().await;
    let b = node(Spec::new(0xb2).extra(Scripted::new(id, address, true))).await;

    // The scripted run gives the address and stays in flight; nothing answers
    // there yet, and this dial is abandoned.
    let first = tokio::time::timeout(
        Duration::from_secs(2),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await;
    assert!(!matches!(first, Ok(Ok(_))), "nothing listens yet");

    let c = node(Spec::new(0xb1).binds(&[address])).await;
    let second = tokio::time::timeout(
        Duration::from_secs(10),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await;
    let conn = match second {
        Ok(Ok(conn)) => conn,
        other => panic!("the in-flight run's address was dropped: {other:?}"),
    };
    assert_eq!(
        within("echo", echo(&conn, b"in flight")).await,
        b"in flight"
    );

    for n in [b, c] {
        n.shutdown().await;
    }
}

/// An address that an ordinary source gave once, and that a referral also
/// named, stands on the ordinary source's word after the referral expires,
/// although that source does not give it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ordinary_source_keeps_its_address_after_the_referral_expires() {
    let gone = node(Spec::new(0xc1)).await;
    let (id, address) = (gone.id(), gone.sockets()[0]);
    gone.shutdown().await;
    let b = node(Spec::new(0xc2).extra(Scripted::new(id, address, false))).await;

    let referred_at = Instant::now();
    b.mesh
        .lookup()
        .refer(id, [address], Duration::from_secs(2), referred_at);
    let down = tokio::time::timeout(
        Duration::from_secs(45),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await
    .expect("a dial to a closed socket ends");
    assert!(down.is_err(), "nothing listens yet");
    tokio::time::sleep(
        Duration::from_secs(2).saturating_sub(referred_at.elapsed()) + Duration::from_millis(100),
    )
    .await;
    assert!(b.mesh.lookup().referral(id, Instant::now()).is_none());

    let c = node(Spec::new(0xc1).binds(&[address])).await;
    let again = tokio::time::timeout(
        Duration::from_secs(10),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await;
    let conn = match again {
        Ok(Ok(conn)) => conn,
        other => panic!("the ordinary source's address was dropped with the referral: {other:?}"),
    };
    assert_eq!(within("echo", echo(&conn, b"ordinary")).await, b"ordinary");

    for n in [b, c] {
        n.shutdown().await;
    }
}

/// Expiry stays attached to the referral's address through dial selection,
/// even while an unrelated lookup run that never named the address is still
/// in flight (so no new run asks the mesh lookup again). An independently
/// supplied route to the same address still works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_referral_is_not_dialled_while_an_unrelated_lookup_is_pending() {
    let gone = node(Spec::new(0xd1)).await;
    let (id, address) = (gone.id(), gone.sockets()[0]);
    gone.shutdown().await;
    let b = node(Spec::new(0xd2).extra(Scripted::silent(id))).await;

    let referred_at = Instant::now();
    b.mesh
        .lookup()
        .refer(id, [address], Duration::from_secs(2), referred_at);
    let down = tokio::time::timeout(
        Duration::from_secs(45),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await
    .expect("a dial to a closed socket ends");
    assert!(down.is_err(), "nothing listens yet");
    tokio::time::sleep(
        Duration::from_secs(2).saturating_sub(referred_at.elapsed()) + Duration::from_millis(100),
    )
    .await;
    assert!(b.mesh.lookup().referral(id, Instant::now()).is_none());

    let c = node(Spec::new(0xd1).binds(&[address])).await;
    let stale = tokio::time::timeout(
        Duration::from_secs(5),
        b.mesh.endpoint().connect(id, ECHO_ALPN),
    )
    .await;
    assert!(
        !matches!(stale, Ok(Ok(_))),
        "the dial selected an expired referral's address while another lookup was pending"
    );

    // Control: the same address given by the application reaches C.
    let given = EndpointAddr::from_parts(id, [TransportAddr::Ip(address)]);
    let conn = within("given", b.mesh.endpoint().connect(given, ECHO_ALPN))
        .await
        .expect("an application-given address answers");
    assert_eq!(within("echo", echo(&conn, b"given")).await, b"given");

    for n in [b, c] {
        n.shutdown().await;
    }
}

/// The seed binary, as shipped: a newcomer that holds only its invite line
/// reaches a willing peer that introduced itself to it.
#[cfg(feature = "seed")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_seed_binary_introduces_and_refers() {
    use std::io::BufRead;
    let identity = scratch("seed-identity");
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_iroh-mesh-seed"))
        .args([
            "--identity",
            identity.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--loopback-scope",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("seed starts");
    let stdout = child.stdout.take().unwrap();
    let line = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        std::io::BufReader::new(stdout)
            .read_line(&mut line)
            .map(|_| line)
    });
    let line = within("invite line", line)
        .await
        .unwrap()
        .expect("seed prints its invite");
    let invite: Invite = line
        .trim()
        .strip_prefix("invite: ")
        .expect("invite prefix")
        .parse()
        .expect("invite");
    let seed_addr = EndpointAddr::from_parts(
        invite.id,
        invite.addrs.iter().copied().map(TransportAddr::Ip),
    );

    let c = node(Spec::new(0x91)).await;
    within("C to seed", c.mesh.introduce(seed_addr))
        .await
        .expect("the seed dialled C back");
    let b = node(Spec::new(0x92)).await;
    b.mesh.lookup().pin(invite.id, invite.addrs);
    let conn = within("reach", b.mesh.reach(c.id(), ECHO_ALPN))
        .await
        .expect("B reached C via the seed");
    assert_eq!(within("echo", echo(&conn, b"seed")).await, b"seed");

    child.kill().expect("stop the seed");
    child.wait().expect("seed exits");
    for n in [b, c] {
        n.shutdown().await;
    }
}

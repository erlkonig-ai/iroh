//! Rendezvous on loopback: an introducer, a registered peer and a requester,
//! iroh-mesh only, with a toy echo ALPN. Loopback has no NAT, so these show
//! the protocol, not hole punching; the NAT witness is
//! `scripts/nat-witness.sh` with the `rendezvous-node` example.

use std::net::SocketAddr;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, EndpointId, MlDsa44SecretKey, TransportAddr};
use iroh_mesh::rendezvous::Status;
use iroh_mesh::{
    MeshError, MeshLookup, RENDEZVOUS_ALPN, Rendezvous, RendezvousConfig, Scope, node::direct_addr,
};

const ECHO_ALPN: &[u8] = b"/iroh-mesh-test/echo/1";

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

struct Node {
    rendezvous: Rendezvous,
    router: Router,
}

async fn node(byte: u8, introducer: bool) -> Node {
    let key = MlDsa44SecretKey::from_seed(&[byte; 32]).expect("ML-DSA-44 seed");
    let lookup = MeshLookup::default();
    let endpoint = iroh_mesh::endpoint_builder(key, &lookup)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .expect("bind address")
        .bind()
        .await
        .expect("bind");
    let config = RendezvousConfig {
        scope: Scope::Loopback,
        accept_registrations: introducer,
        dial_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        ..RendezvousConfig::default()
    };
    let rendezvous = Rendezvous::new(endpoint.clone(), config);
    let router = Router::builder(endpoint)
        .accept(RENDEZVOUS_ALPN, rendezvous.clone())
        .accept(ECHO_ALPN, Echo)
        .spawn();
    Node { rendezvous, router }
}

impl Node {
    fn id(&self) -> EndpointId {
        self.router.endpoint().id()
    }
    fn addr(&self) -> EndpointAddr {
        EndpointAddr::from_parts(
            self.id(),
            self.router
                .endpoint()
                .bound_sockets()
                .into_iter()
                .map(TransportAddr::Ip),
        )
    }
    fn socket(&self) -> SocketAddr {
        self.router.endpoint().bound_sockets()[0]
    }
}

const T: Duration = Duration::from_secs(30);

async fn within<F: std::future::Future>(what: &str, fut: F) -> F::Output {
    tokio::time::timeout(T, fut)
        .await
        .unwrap_or_else(|_| panic!("{what} did not end within {T:?}"))
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    within(what, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

/// The receipt in miniature: B reaches C through I at C's observed address,
/// C dialled B back on I's word, and B and C keep talking after I is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_peers_meet_through_an_introducer_and_keep_talking_after_it_leaves() {
    let i = node(1, true).await;
    let c = node(3, false).await;
    let b = node(2, false).await;

    let registration = within("register", c.rendezvous.register(i.addr()))
        .await
        .expect("C registers with I");
    assert_eq!(registration.observed, c.socket(), "I observed C's socket");
    assert_eq!(i.rendezvous.registered_len(), 1);

    let conn = within(
        "connect_via",
        b.rendezvous.connect_via(i.addr(), c.id(), ECHO_ALPN),
    )
    .await
    .expect("B reaches C through I");
    assert_eq!(conn.remote_id(), c.id(), "the dial authenticated C");
    assert_eq!(
        direct_addr(&conn),
        Some(c.socket()),
        "B dialled C at the address I observed"
    );
    eventually("C's punch toward B", || registration.punched() == 1).await;
    assert_eq!(within("echo", echo(&conn, b"before")).await, b"before");

    // The introducer leaves; the direct connection does not need it.
    within("I shutdown", i.router.shutdown())
        .await
        .expect("router shutdown");
    for n in 0..5u8 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let text = [b'a', n];
        assert_eq!(within("echo after", echo(&conn, &text)).await, text);
    }
    drop(registration);
    b.router.shutdown().await.ok();
    c.router.shutdown().await.ok();
}

/// The introducer answers a CONNECT with the address it observed the target
/// at, never another, and tells the target to dial the requester. On
/// loopback the target's punch alone would already teach the requester the
/// right address, so the connection test above cannot see a wrong answer;
/// this one asks without dialling.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_is_the_targets_observed_address() {
    let i = node(41, true).await;
    let c = node(43, false).await;
    let b = node(42, false).await;
    let registration = within("register", c.rendezvous.register(i.addr()))
        .await
        .expect("C registers");
    let answer = within("ask", b.rendezvous.ask(i.addr(), c.id()))
        .await
        .expect("I answers for C");
    assert_eq!(answer, c.socket(), "the answer is where I observed C");
    eventually("C's punch toward B", || registration.punched() == 1).await;
    drop(registration);
    for n in [i, b, c] {
        n.router.shutdown().await.ok();
    }
}

/// A CONNECT for a peer that holds no registration is refused, and nothing
/// is dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unregistered_target_is_refused() {
    let i = node(11, true).await;
    let c = node(13, false).await;
    let b = node(12, false).await;
    let err = within(
        "connect_via",
        b.rendezvous.connect_via(i.addr(), c.id(), ECHO_ALPN),
    )
    .await
    .expect_err("C never registered");
    assert!(
        matches!(err, MeshError::RendezvousRefused(Status::NotRegistered)),
        "{err}"
    );
    for n in [i, b, c] {
        n.router.shutdown().await.ok();
    }
}

/// A node that is not an introducer refuses to hold registrations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_node_offers_no_rendezvous() {
    let plain = node(21, false).await;
    let c = node(23, false).await;
    let err = within("register", c.rendezvous.register(plain.addr()))
        .await
        .expect_err("plain nodes hold no registrations");
    assert!(
        matches!(err, MeshError::RendezvousRefused(Status::NotOffered)),
        "{err}"
    );
    assert_eq!(plain.rendezvous.registered_len(), 0);
    for n in [plain, c] {
        n.router.shutdown().await.ok();
    }
}

/// A registration lasts as long as its connection: once the registrant drops
/// it, the introducer forgets it and refuses CONNECTs for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_ends_with_its_connection() {
    let i = node(31, true).await;
    let c = node(33, false).await;
    let b = node(32, false).await;
    let registration = within("register", c.rendezvous.register(i.addr()))
        .await
        .expect("C registers");
    eventually("I holds C", || i.rendezvous.registered_len() == 1).await;
    drop(registration);
    eventually("I forgets C", || i.rendezvous.registered_len() == 0).await;
    let err = within(
        "connect_via",
        b.rendezvous.connect_via(i.addr(), c.id(), ECHO_ALPN),
    )
    .await
    .expect_err("C's registration is gone");
    assert!(
        matches!(err, MeshError::RendezvousRefused(Status::NotRegistered)),
        "{err}"
    );
    for n in [i, b, c] {
        n.router.shutdown().await.ok();
    }
}

/// One seed endpoint serving both `MESH_ALPN` and `RENDEZVOUS_ALPN` answers
/// `INTRODUCE`/`FIND_PEERS` and `REGISTER`/`CONNECT` on the same router.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_seed_serves_both_mesh_and_rendezvous() {
    use std::sync::Arc;
    use iroh_mesh::{MESH_ALPN, Mesh, MeshConfig, NoContacts};

    let seed_key = MlDsa44SecretKey::from_seed(&[41; 32]).expect("ML-DSA-44 seed");
    let seed_lookup = MeshLookup::default();
    let seed_ep = iroh_mesh::endpoint_builder(seed_key, &seed_lookup)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .expect("bind")
        .bind()
        .await
        .expect("bind");
    let seed_mesh = Mesh::new(
        seed_ep.clone(),
        seed_lookup,
        Arc::new(NoContacts),
        MeshConfig {
            scope: Scope::Loopback,
            accept_introductions: true,
            ..MeshConfig::default()
        },
    );
    let seed_rdv = Rendezvous::new(
        seed_ep.clone(),
        RendezvousConfig {
            scope: Scope::Loopback,
            accept_registrations: true,
            dial_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(5),
            ..RendezvousConfig::default()
        },
    );
    let seed_router = Router::builder(seed_ep.clone())
        .accept(MESH_ALPN, seed_mesh.clone())
        .accept(RENDEZVOUS_ALPN, seed_rdv.clone())
        .spawn();
    let seed_addr = EndpointAddr::from_parts(
        seed_ep.id(),
        seed_ep.bound_sockets().into_iter().map(TransportAddr::Ip),
    );

    let a_key = MlDsa44SecretKey::from_seed(&[42; 32]).expect("ML-DSA-44 seed");
    let a_lookup = MeshLookup::default();
    let a_ep = iroh_mesh::endpoint_builder(a_key, &a_lookup)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0".parse::<SocketAddr>().unwrap())
        .expect("bind")
        .bind()
        .await
        .expect("bind");
    let a_mesh = Mesh::new(
        a_ep.clone(),
        a_lookup,
        Arc::new(NoContacts),
        MeshConfig {
            scope: Scope::Loopback,
            ..MeshConfig::default()
        },
    );
    let a_router = Router::builder(a_ep.clone())
        .accept(MESH_ALPN, a_mesh.clone())
        .spawn();

    let b = node(43, false).await;
    let c = node(44, false).await;

    let intro = within("introduce", a_mesh.introduce(seed_addr.clone()))
        .await
        .expect("A introduces to dual-protocol seed");
    assert_eq!(intro.observed, a_ep.bound_sockets()[0]);
    assert_eq!(seed_mesh.verified_len(), 1);

    let _reg = within("register", c.rendezvous.register(seed_addr.clone()))
        .await
        .expect("C registers on dual-protocol seed");
    eventually("seed holds C", || seed_rdv.registered_len() == 1).await;

    let conn = within(
        "connect_via",
        b.rendezvous.connect_via(seed_addr, c.id(), ECHO_ALPN),
    )
    .await
    .expect("B connects to C via dual-protocol seed");
    assert_eq!(echo(&conn, b"dual-seed").await, b"dual-seed");
    conn.close(0u32.into(), b"done");

    for r in [seed_router, a_router, b.router, c.router] {
        r.shutdown().await.ok();
    }
}

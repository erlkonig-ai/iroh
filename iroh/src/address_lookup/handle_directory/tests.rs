//! A cold peer finds an ML-DSA-44 endpoint by its handle alone, through a local
//! directory of signed address statements, and dials it.
//!
//! The directory here is an in-process axum server over [`AddressDirectory`]: a dumb
//! store that refuses what a reader would refuse and keeps the newest statement per
//! handle by the statement's own signed `issued_at`. A "rogue" switch makes it serve
//! chosen bytes instead, to show what a lying directory can and cannot do.

use std::{
    future::IntoFuture,
    net::{Ipv4Addr, SocketAddr},
    str::FromStr,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::put,
};
use iroh_base::{EndpointId, Identity, TransportAddr};
use iroh_dns::{
    address_statement::{
        AddressDirectory, AddressStatement, PutOutcome, SelectError, encode_response,
    },
    endpoint_info::EndpointData,
};
use iroh_relay::tls::{CaTlsConfig, default_provider};
use n0_error::{Result, StdResultExt};
use n0_future::{
    task::AbortOnDropHandle,
    time::{Duration, Instant},
};
use n0_tracing_test::traced_test;
use tokio::sync::oneshot;
use url::Url;

use super::{HandleDirectory, HandleDirectoryError, now_micros};
use crate::{Endpoint, MlDsa44SecretKey, RelayMode, endpoint::presets};

const ALPN: &[u8] = b"handle-directory-test";
const WAIT: Duration = Duration::from_secs(20);

#[derive(Debug, Default)]
struct Directory {
    store: Mutex<AddressDirectory>,
    /// When set, every GET answers exactly these bytes instead of the store.
    rogue: Mutex<Option<Vec<Vec<u8>>>>,
}

impl Directory {
    fn held(&self, id: EndpointId) -> Vec<AddressStatement> {
        self.store.lock().unwrap().get(id, now_micros()).to_vec()
    }
}

async fn put_statement(
    State(dir): State<Arc<Directory>>,
    Path(id): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    let Ok(id) = EndpointId::from_str(&id) else {
        return (StatusCode::BAD_REQUEST, "bad endpoint id".to_string());
    };
    match dir.store.lock().unwrap().put(id, &body, now_micros()) {
        Ok(PutOutcome::Stored | PutOutcome::Unchanged) => (StatusCode::NO_CONTENT, String::new()),
        Ok(PutOutcome::Conflicting) => (StatusCode::NO_CONTENT, "conflicting".to_string()),
        Err(err) => (StatusCode::BAD_REQUEST, err.to_string()),
    }
}

async fn get_statements(
    State(dir): State<Arc<Directory>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Ok(id) = EndpointId::from_str(&id) else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    if let Some(rogue) = dir.rogue.lock().unwrap().as_ref() {
        return (
            StatusCode::OK,
            encode_response(rogue.iter().map(Vec::as_slice)),
        );
    }
    let held = dir.held(id);
    if held.is_empty() {
        return (StatusCode::NOT_FOUND, Vec::new());
    }
    (
        StatusCode::OK,
        encode_response(held.iter().map(AddressStatement::as_bytes)),
    )
}

/// Runs the directory on loopback; dropping the sender stops it.
async fn run_directory(dir: Arc<Directory>) -> Result<(Url, oneshot::Sender<()>)> {
    let app = Router::new()
        .route("/directory/{id}", put(put_statement).get(get_statements))
        .with_state(dir);
    let listener = tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .anyerr()?;
    let url: Url = format!("http://{}/directory", listener.local_addr().anyerr()?)
        .parse()
        .anyerr()?;
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::select! {
            _ = rx => {}
            _ = axum::serve(listener, app).into_future() => {}
        }
    });
    Ok((url, tx))
}

fn ml_dsa(seed: u8) -> Identity {
    MlDsa44SecretKey::from_seed(&[seed; 32]).unwrap().into()
}

fn client_tls() -> rustls::ClientConfig {
    CaTlsConfig::insecure_skip_verify()
        .client_config(default_provider())
        .expect("infallible")
}

/// A reader that never publishes.
fn reader(url: &Url) -> HandleDirectory {
    HandleDirectory::builder(url.clone())
        .publish(false)
        .build(None, client_tls())
}

/// An endpoint with `identity` whose only address lookup is the directory; it accepts
/// and holds every incoming connection.
async fn endpoint(
    identity: Identity,
    relay_map: &iroh_relay::RelayMap,
    lookup: impl crate::address_lookup::AddressLookupBuilder,
) -> Result<(Endpoint, AbortOnDropHandle<()>)> {
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(relay_map.clone()))
        .ca_tls_config(CaTlsConfig::insecure_skip_verify())
        .identity(identity)
        .alpns(vec![ALPN.to_vec()])
        .address_lookup(lookup)
        .bind()
        .await?;
    let accept = tokio::spawn({
        let ep = ep.clone();
        async move {
            let mut held = Vec::new();
            while let Some(incoming) = ep.accept().await {
                if let Ok(accepting) = incoming.accept() {
                    if let Ok(conn) = accepting.await {
                        held.push(conn);
                    }
                }
            }
        }
    });
    Ok((ep, AbortOnDropHandle::new(accept)))
}

/// Waits until the directory holds a statement for `id` that is newer than `after`
/// and names a relay.
async fn wait_published(dir: &Directory, id: EndpointId, after: u64) -> Result<AddressStatement> {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(held) = dir.held(id).into_iter().next() {
            if held.issued_at() > after && held.attrs().iter().any(|a| a.starts_with("relay=")) {
                return Ok(held);
            }
        }
        if Instant::now() > deadline {
            n0_error::bail_any!("no statement for {id} newer than {after} within {WAIT:?}");
        }
        n0_future::time::sleep(Duration::from_millis(50)).await;
    }
}

fn direct_addrs(statement: &AddressStatement) -> Vec<SocketAddr> {
    let mut addrs: Vec<SocketAddr> = statement
        .endpoint_info()
        .data
        .addrs()
        .filter_map(|a| match a {
            TransportAddr::Ip(addr) => Some(*addr),
            _ => None,
        })
        .collect();
    addrs.sort();
    addrs
}

/// The cold-peer case. B is an ML-DSA-44 endpoint that publishes to the directory. A
/// has no cache, no mDNS and no connection to B; it knows B's handle and the
/// directory's URL, nothing else. It dials the handle, the directory answers B's
/// signed statement, A checks it against the handle, and TLS proves B holds the key.
/// Then B moves (a new socket under the same identity) and a fresh cold peer follows.
#[cfg(with_crypto_provider)]
#[tokio::test]
#[traced_test]
async fn cold_peer_dials_a_handle_through_the_directory() -> Result<()> {
    let dir = Arc::new(Directory::default());
    let (url, _stop) = run_directory(dir.clone()).await?;
    let (relay_map, _relay_url, _relay) = crate::test_utils::run_relay_server().await?;

    let b_identity = ml_dsa(0xB0);
    let b_handle = b_identity.endpoint_id();
    let (b, _b_accept) = endpoint(
        b_identity.clone(),
        &relay_map,
        HandleDirectory::builder(url.clone()),
    )
    .await?;
    assert_eq!(b.id(), b_handle);
    let first = wait_published(&dir, b_handle, 0).await?;
    assert_eq!(first.endpoint_id(), b_handle);

    // Control: a cold peer whose directory does not hold B cannot dial B's handle.
    let (empty_url, _stop_empty) = run_directory(Arc::new(Directory::default())).await?;
    let (z, _z_accept) = endpoint(ml_dsa(0xD0), &relay_map, reader(&empty_url)).await?;
    let refused = tokio::time::timeout(WAIT, z.connect(b_handle, ALPN))
        .await
        .std_context("control connect timed out")?;
    let err = refused.expect_err("dialled a handle no directory knows");
    println!("CONTROL empty directory: {err}");
    z.close().await;

    // A, cold: its only address lookup is a reader of the directory.
    let a_lookup = reader(&url);
    let (a, _a_accept) = endpoint(ml_dsa(0xA0), &relay_map, a_lookup.clone()).await?;
    let conn = tokio::time::timeout(WAIT, a.connect(b_handle, ALPN))
        .await
        .std_context("connect timed out")??;
    assert_eq!(conn.remote_id(), b_handle);
    let mark = a_lookup.high_water(b_handle).expect("A looked B up");
    assert!(mark >= first.issued_at());
    println!(
        "COLD_LOOKUP handle_in={b_handle} scheme={:?} issued_at={} attrs={:?} statement_bytes={} tls_remote_id={} high_water={mark}",
        first.scheme(),
        first.issued_at(),
        first.attrs(),
        first.as_bytes().len(),
        conn.remote_id(),
    );
    conn.close(0u32.into(), b"done");
    a.close().await;

    // B moves: same identity, new socket, so new direct addresses.
    let before = wait_published(&dir, b_handle, 0).await?;
    b.close().await;
    let (b2, _b2_accept) = endpoint(
        b_identity.clone(),
        &relay_map,
        HandleDirectory::builder(url.clone()),
    )
    .await?;
    let moved = wait_published(&dir, b_handle, before.issued_at()).await?;
    assert_eq!(moved.endpoint_id(), b_handle);
    assert_ne!(
        direct_addrs(&moved),
        direct_addrs(&before),
        "B's socket moved"
    );

    // A fresh cold peer finds the new statement, and reaches B2.
    let c_lookup = reader(&url);
    let fresh = c_lookup.lookup(b_handle).await.anyerr()?;
    assert_eq!(fresh.as_bytes(), moved.as_bytes());
    let (c, _c_accept) = endpoint(ml_dsa(0xC0), &relay_map, c_lookup.clone()).await?;
    let conn = tokio::time::timeout(WAIT, c.connect(b_handle, ALPN))
        .await
        .std_context("connect timed out")??;
    assert_eq!(conn.remote_id(), b_handle);
    println!(
        "ADDRESS_CHANGE handle={b_handle} before issued_at={} addrs={:?} after issued_at={} addrs={:?} tls_remote_id={}",
        before.issued_at(),
        direct_addrs(&before),
        moved.issued_at(),
        direct_addrs(&moved),
        conn.remote_id(),
    );
    conn.close(0u32.into(), b"done");
    c.close().await;
    b2.close().await;
    Ok(())
}

fn data(port: u16) -> EndpointData {
    EndpointData::from_iter([
        TransportAddr::Relay("https://relay.example.test./".parse().unwrap()),
        TransportAddr::Ip(SocketAddr::from(([192, 0, 2, 7], port))),
    ])
}

fn statement(identity: &Identity, port: u16, issued_at: u64) -> AddressStatement {
    AddressStatement::sign(identity, &data(port), issued_at, issued_at + 600_000_000).unwrap()
}

/// Over HTTP, the reader follows an address change; a directory that later serves the
/// older statement is caught by a returning reader but not by a cold one; a directory
/// that serves a foreign signer's or tampered bytes is caught by both; two statements
/// with one `issued_at` are surfaced, not resolved.
#[tokio::test]
#[traced_test]
async fn what_a_directory_can_and_cannot_do_to_a_reader() -> Result<()> {
    let dir = Arc::new(Directory::default());
    let (url, _stop) = run_directory(dir.clone()).await?;
    let b = ml_dsa(0xB1);
    let handle = b.endpoint_id();
    let publisher = reader(&url);
    let now = now_micros();

    let old = statement(&b, 1111, now - 2_000_000);
    let new = statement(&b, 2222, now - 1_000_000);
    publisher.client.put(&old).await.anyerr()?;
    let returning = reader(&url);
    assert_eq!(
        returning.lookup(handle).await.anyerr()?.as_bytes(),
        old.as_bytes()
    );
    publisher.client.put(&new).await.anyerr()?;
    let got = returning.lookup(handle).await.anyerr()?;
    assert_eq!(
        got.as_bytes(),
        new.as_bytes(),
        "the address change is followed"
    );

    // The honest directory refuses to go back.
    match publisher.client.put(&old).await {
        Err(HandleDirectoryError::Status(StatusCode::BAD_REQUEST)) => {}
        other => panic!("directory took an older statement: {other:?}"),
    }

    // A rogue directory serves the older, still valid statement.
    *dir.rogue.lock().unwrap() = Some(vec![old.as_bytes().to_vec()]);
    match returning.lookup(handle).await {
        Err(HandleDirectoryError::Select(SelectError::Stale { newest, high_water })) => {
            assert_eq!((newest, high_water), (old.issued_at(), new.issued_at()));
        }
        other => panic!("returning reader took a rollback: {other:?}"),
    }
    let cold = reader(&url);
    let rolled_back = cold.lookup(handle).await.anyerr()?;
    assert_eq!(
        rolled_back.as_bytes(),
        old.as_bytes(),
        "a cold reader cannot tell: only expiry bounds this"
    );

    // A rogue directory serves a foreign signer's statement, or tampered bytes.
    let foreign = statement(&ml_dsa(0xEE), 3333, now);
    let mut tampered = new.as_bytes().to_vec();
    let at = tampered.len() - 2420 - 6;
    tampered[at] ^= 1;
    for (name, bytes) in [
        ("foreign", foreign.as_bytes().to_vec()),
        ("tampered", tampered),
    ] {
        *dir.rogue.lock().unwrap() = Some(vec![bytes]);
        match reader(&url).lookup(handle).await {
            Err(HandleDirectoryError::Select(SelectError::NoValidStatement(errors))) => {
                println!("ROGUE_{name} refused: {errors:?}");
            }
            other => panic!("{name} statement accepted: {other:?}"),
        }
    }

    // Two statements with one issued_at, both validly signed by B: surfaced, not picked.
    let twin_a = statement(&b, 4444, now);
    let twin_b = statement(&b, 5555, now);
    *dir.rogue.lock().unwrap() = None;
    publisher.client.put(&twin_a).await.anyerr()?;
    publisher.client.put(&twin_b).await.anyerr()?;
    assert_eq!(dir.held(handle).len(), 2, "the directory keeps both");
    match reader(&url).lookup(handle).await {
        Err(HandleDirectoryError::Select(SelectError::Conflict {
            issued_at,
            statements,
        })) => {
            assert_eq!(issued_at, now);
            assert_eq!(statements.len(), 2);
            println!(
                "CONFLICT surfaced at issued_at={issued_at}: {} statements",
                statements.len()
            );
        }
        other => panic!("conflict resolved silently: {other:?}"),
    }
    Ok(())
}

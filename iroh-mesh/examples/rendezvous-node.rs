//! One process of the rendezvous NAT witness (`scripts/nat-witness.sh`).
//!
//! ```text
//! rendezvous-node introducer <bind> <seed> <invite-out>
//! rendezvous-node listen     <bind> <seed> <introducer-invite> <handle-out>
//! rendezvous-node dial       <bind> <seed> <introducer-invite> <target-handle> <seconds>
//! rendezvous-node cold       <bind> <seed> <target-invite> <seconds>
//! ```
//!
//! `seed` is one byte; the node's ML-DSA-44 key is derived from it, so a run
//! is reproducible. Every node binds exactly `bind` (IPv4) with relays,
//! DNS, pkarr and mDNS off, and uses the global address scope. Each writes
//! its pid to `$RDV_PID_FILE` if that is set. Lines that the script reads
//! start with an upper-case word; `ms=` is Unix time in milliseconds.

use std::net::SocketAddr;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, MlDsa44SecretKey, TransportAddr};
use iroh_mesh::node::direct_addr;
use iroh_mesh::{
    Invite, MeshLookup, RENDEZVOUS_ALPN, Rendezvous, RendezvousConfig, Scope, handle_hex,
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

fn ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_millis()
}

type Error = Box<dyn std::error::Error + Send + Sync>;

async fn start(bind: &str, seed: &str, introducer: bool) -> Result<(Rendezvous, Router), Error> {
    let byte: u8 = seed.parse()?;
    let key = MlDsa44SecretKey::from_seed(&[byte; 32]).map_err(|e| format!("{e:?}"))?;
    let lookup = MeshLookup::default();
    let endpoint = iroh_mesh::endpoint_builder(key, &lookup)
        .clear_ip_transports()
        .bind_addr(SocketAddr::from_str(bind)?)?
        .bind()
        .await?;
    let config = RendezvousConfig {
        scope: Scope::Global,
        accept_registrations: introducer,
        ..RendezvousConfig::default()
    };
    let rendezvous = Rendezvous::new(endpoint.clone(), config);
    let router = Router::builder(endpoint)
        .accept(RENDEZVOUS_ALPN, rendezvous.clone())
        .accept(ECHO_ALPN, Echo)
        .spawn();
    println!(
        "NODE id={} bound={:?}",
        handle_hex(&router.endpoint().id()),
        router.endpoint().bound_sockets()
    );
    Ok((rendezvous, router))
}

fn addr_of(invite: &Invite) -> EndpointAddr {
    EndpointAddr::from_parts(
        invite.id,
        invite.addrs.iter().copied().map(TransportAddr::Ip),
    )
}

async fn echo(conn: &Connection, text: &[u8]) -> Result<Vec<u8>, Error> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(text).await?;
    send.finish()?;
    Ok(recv.read_to_end(1024).await?)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Ok(path) = std::env::var("RDV_PID_FILE") {
        std::fs::write(path, std::process::id().to_string())?;
    }
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["introducer", bind, seed, out] => {
            let (_rendezvous, router) = start(bind, seed, true).await?;
            let invite = format!("{}@{}", handle_hex(&router.endpoint().id()), bind);
            std::fs::write(out, &invite)?;
            println!("INTRODUCER invite={invite} ms={}", ms());
            std::future::pending::<()>().await;
        }
        ["listen", bind, seed, introducer, out] => {
            let (rendezvous, router) = start(bind, seed, false).await?;
            let introducer = Invite::from_str(introducer)?;
            let registration = rendezvous.register(addr_of(&introducer)).await?;
            std::fs::write(out, handle_hex(&router.endpoint().id()))?;
            println!("REGISTERED observed={} ms={}", registration.observed, ms());
            let mut seen = 0;
            loop {
                let punched = registration.punched();
                if punched != seen {
                    seen = punched;
                    println!("PUNCHED n={seen} ms={}", ms());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        ["dial", bind, seed, introducer, target, seconds] => {
            let (rendezvous, _router) = start(bind, seed, false).await?;
            let introducer = Invite::from_str(introducer)?;
            let target = Invite::from_str(&format!("{target}@127.0.0.1:1"))?.id;
            let began = ms();
            let conn = match rendezvous
                .connect_via(addr_of(&introducer), target, ECHO_ALPN)
                .await
            {
                Ok(conn) => conn,
                Err(e) => {
                    println!("CONNECT_FAILED error={e} after_ms={}", ms() - began);
                    std::process::exit(2);
                }
            };
            println!(
                "CONNECTED remote={} path={:?} after_ms={} ms={}",
                handle_hex(&conn.remote_id()),
                direct_addr(&conn),
                ms() - began,
                ms()
            );
            let until = ms() + u128::from(seconds.parse::<u64>()?) * 1000;
            let mut n = 0u32;
            while ms() < until {
                let text = format!("echo {n}");
                match tokio::time::timeout(Duration::from_secs(3), echo(&conn, text.as_bytes()))
                    .await
                {
                    Ok(Ok(back)) if back == text.as_bytes() => {
                        println!("ECHO n={n} ok path={:?} ms={}", direct_addr(&conn), ms())
                    }
                    Ok(Ok(_)) => println!("ECHO n={n} fail=mismatch ms={}", ms()),
                    Ok(Err(e)) => println!("ECHO n={n} fail={e} ms={}", ms()),
                    Err(_) => println!("ECHO n={n} fail=timeout ms={}", ms()),
                }
                n += 1;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            println!("DONE ms={}", ms());
        }
        ["cold", bind, seed, target, seconds] => {
            let (_rendezvous, router) = start(bind, seed, false).await?;
            let target = Invite::from_str(target)?;
            let began = ms();
            let dialled = tokio::time::timeout(
                Duration::from_secs(seconds.parse()?),
                router.endpoint().connect(addr_of(&target), ECHO_ALPN),
            )
            .await;
            match dialled {
                Ok(Ok(conn)) => println!(
                    "COLD_OK path={:?} after_ms={}",
                    direct_addr(&conn),
                    ms() - began
                ),
                Ok(Err(e)) => println!("COLD_FAILED error={e} after_ms={}", ms() - began),
                Err(_) => println!("COLD_FAILED error=timeout after_ms={}", ms() - began),
            }
        }
        _ => {
            eprintln!("usage: see the doc comment in iroh-mesh/examples/rendezvous-node.rs");
            std::process::exit(64);
        }
    }
    Ok(())
}

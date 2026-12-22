//! `iroh-mesh-seed --identity <file> --bind <ip:port> [--bind <ip6:port>] [--loopback-scope]`
//!
//! A mesh seed: it accepts introductions, dials back only to verify them,
//! answers FIND_PEERS, and holds rendezvous registrations for zero-forwarding
//! NAT hole-punching. Relays are off; there is no DNS, pkarr or mDNS; it serves
//! only the mesh and rendezvous ALPNs. The identity file holds a 32-byte ML-DSA-44 seed
//! as 64 hex digits; it is created (mode 0600) when missing. The seed prints
//! its invite line and runs until interrupted.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use iroh::MlDsa44SecretKey;
use iroh::protocol::Router;
use iroh_mesh::{
    Invite, MESH_ALPN, Mesh, MeshConfig, MeshLookup, NoContacts, RENDEZVOUS_ALPN, Rendezvous,
    RendezvousConfig, Scope,
};

struct Args {
    identity: PathBuf,
    binds: Vec<SocketAddr>,
    scope: Scope,
}

const USAGE: &str = "usage: iroh-mesh-seed --identity <file> --bind <ip:port> [--bind <ip6:port>] [--loopback-scope]";

fn parse_args() -> Result<Args, String> {
    let mut identity = None;
    let mut binds = Vec::new();
    let mut scope = Scope::Global;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--identity" => {
                identity = Some(PathBuf::from(args.next().ok_or("--identity needs a file")?))
            }
            "--bind" => {
                let addr: SocketAddr = args
                    .next()
                    .ok_or("--bind needs ip:port")?
                    .parse()
                    .map_err(|e| format!("--bind: {e}"))?;
                if binds
                    .iter()
                    .any(|b: &SocketAddr| b.is_ipv4() == addr.is_ipv4())
                {
                    return Err("at most one --bind per address family".into());
                }
                binds.push(addr);
            }
            "--loopback-scope" => scope = Scope::Loopback,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let identity = identity.ok_or("--identity is required")?;
    if binds.is_empty() {
        return Err("at least one --bind is required".into());
    }
    Ok(Args {
        identity,
        binds,
        scope,
    })
}

fn load_or_create_seed(path: &PathBuf) -> Result<[u8; 32], String> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let text = text.trim();
            let mut seed = [0u8; 32];
            if text.len() != 64 {
                return Err(format!("{}: expected 64 hex digits", path.display()));
            }
            for (i, pair) in text.as_bytes().chunks_exact(2).enumerate() {
                let pair = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
                seed[i] = u8::from_str_radix(pair, 16)
                    .map_err(|_| format!("{}: not hex", path.display()))?;
            }
            Ok(seed)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            getrandom(&mut seed)?;
            let text: String = seed.iter().map(|b| format!("{b:02x}")).collect();
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            file.write_all(format!("{text}\n").as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(seed)
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn getrandom(buf: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .map_err(|e| format!("/dev/urandom: {e}"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let seed = match load_or_create_seed(&args.identity) {
        Ok(seed) => seed,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(1);
        }
    };
    let key = match MlDsa44SecretKey::from_seed(&seed) {
        Ok(key) => key,
        Err(e) => {
            eprintln!("identity: {e}");
            return ExitCode::from(1);
        }
    };
    // The seed dials only for dial-backs, at the exact observed address; its
    // lookup stays empty.
    let lookup = MeshLookup::default();
    let mut builder = iroh_mesh::endpoint_builder(key, &lookup).clear_ip_transports();
    for bind in &args.binds {
        builder = match builder.bind_addr(*bind) {
            Ok(builder) => builder,
            Err(e) => {
                eprintln!("--bind {bind}: {e}");
                return ExitCode::from(2);
            }
        };
    }
    let endpoint = match builder.bind().await {
        Ok(endpoint) => endpoint,
        Err(e) => {
            eprintln!("bind: {e}");
            return ExitCode::from(1);
        }
    };
    let config = MeshConfig {
        scope: args.scope,
        accept_introductions: true,
        ..MeshConfig::default()
    };
    let mesh = Mesh::new(endpoint.clone(), lookup, Arc::new(NoContacts), config);
    let rendezvous = Rendezvous::new(
        endpoint.clone(),
        RendezvousConfig {
            scope: args.scope,
            accept_registrations: true,
            ..RendezvousConfig::default()
        },
    );
    let router = Router::builder(endpoint.clone())
        .accept(MESH_ALPN, mesh)
        .accept(RENDEZVOUS_ALPN, rendezvous)
        .spawn();
    let invite = Invite {
        id: endpoint.id(),
        addrs: endpoint.bound_sockets(),
    };
    println!("invite: {invite}");
    if tokio::signal::ctrl_c().await.is_err() {
        eprintln!("cannot wait for interrupt");
    }
    router.shutdown().await.ok();
    ExitCode::SUCCESS
}

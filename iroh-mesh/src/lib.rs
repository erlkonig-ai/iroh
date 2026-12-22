//! iroh-mesh: a small peer layer for iroh endpoints.
//!
//! A node that wants to be found INTRODUCEs itself to a peer that accepts
//! introductions. That peer dials it back at the address it observed, expecting
//! the requester's handle, and only then keeps it as verified, for
//! [`MAX_LIFETIME`] from that moment. Any node answers FIND_PEERS with the
//! verified peers it holds nearest a target, each with its remaining lifetime.
//! What a node learns that way goes into its [`MeshLookup`], the address lookup
//! its endpoint dials through. Where it reached a peer itself, it keeps as a
//! saved contact in a [`ContactStore`].
//!
//! Two nodes behind NATs that cannot dial each other cold meet through
//! [`Rendezvous`]: an introducer both already reach passes each the other's
//! observed address, and both dial at once. The introducer forwards nothing.
//!
//! The crate knows no application protocol: an application dials its own ALPN
//! through [`Mesh::reach`] or the endpoint, and the mesh only supplies
//! addresses. Every dial authenticates the handle in TLS; nothing the mesh
//! hands on authorizes anything.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::Duration;

pub mod contacts;
mod hex;
pub mod invite;
pub mod lookup;
pub mod node;
pub mod rendezvous;
pub mod scope;
pub mod table;
pub mod wire;

pub use contacts::{Contact, ContactStore, FileContactStore, NoContacts, Reached};
pub use invite::Invite;
pub use lookup::MeshLookup;
pub use node::{Introduced, Mesh, MeshConfig, MeshError};
pub use rendezvous::{RENDEZVOUS_ALPN, Registration, Rendezvous, RendezvousConfig};
pub use scope::Scope;

/// The mesh protocol's ALPN.
pub const MESH_ALPN: &[u8] = b"/iroh-mesh/peers/1";

/// Direct addresses kept or handed on per peer, at most.
pub const MAX_ADDRS: usize = 4;

/// The longest a verification holds, and the default: ten minutes from the
/// moment it was made.
pub const MAX_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// A handle as lower-case hex, as invites and contact files write it.
pub fn handle_hex(id: &iroh::EndpointId) -> String {
    hex::encode(id.as_bytes())
}

/// The TLS crypto provider: aws-lc-rs, offering the hybrid X25519MLKEM768
/// key exchange first. Whether a given connection negotiated it is a property
/// of that handshake, not of this offer.
pub fn pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    let mut provider = default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    Arc::new(provider)
}

/// An endpoint builder for a mesh node: `identity`, the PQ-preferring crypto
/// provider, relays off, and `lookup` as the only address lookup (no DNS,
/// pkarr or mDNS). The caller adds bind addresses and binds.
pub fn endpoint_builder(
    identity: impl Into<iroh::Identity>,
    lookup: &MeshLookup,
) -> iroh::endpoint::Builder {
    iroh::Endpoint::builder(iroh::endpoint::presets::Empty)
        .crypto_provider(pq_crypto_provider())
        .identity(identity)
        .relay_mode(iroh::RelayMode::Disabled)
        .clear_address_lookup()
        .address_lookup(lookup.clone())
}

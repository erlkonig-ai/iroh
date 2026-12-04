//! An endpoint's own identity: the secret it authenticates with in TLS and to relays.
//!
//! The types live in `iroh-base` (feature `ml-dsa`) so the relay protocol can use them too.

pub use iroh_base::{Identity, MlDsa44KeyError, MlDsa44SecretKey};

//! An endpoint's own identity: the secret it authenticates with in TLS.
//!
//! The [`EndpointId`] is the handle of the identity's typed public key, for every
//! scheme; see [`IdentityScheme::key_handle`].

use std::sync::Arc;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_44_SIGNING, PqdsaKeyPair};
use crate::{EndpointId, IdentityScheme, SecretKey};

/// The secret an endpoint authenticates with.
#[derive(Clone, derive_more::Debug)]
#[non_exhaustive]
pub enum Identity {
    /// An Ed25519 key.
    Ed25519(SecretKey),
    /// An ML-DSA-44 key pair.
    MlDsa44(MlDsa44SecretKey),
}

impl Identity {
    /// The identity's scheme.
    pub fn scheme(&self) -> IdentityScheme {
        match self {
            Identity::Ed25519(_) => IdentityScheme::Ed25519,
            Identity::MlDsa44(_) => IdentityScheme::MlDsa44,
        }
    }

    /// The identity's canonical public-key bytes, without the scheme id.
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Identity::Ed25519(key) => key.public().as_bytes().to_vec(),
            Identity::MlDsa44(key) => key.public_key_bytes().to_vec(),
        }
    }

    /// The endpoint id this identity authenticates as: its public key's handle.
    pub fn endpoint_id(&self) -> EndpointId {
        match self {
            Identity::Ed25519(key) => key.endpoint_id(),
            Identity::MlDsa44(key) => key.endpoint_id(),
        }
    }

    /// The typed public-key blob: the scheme id followed by the canonical key.
    ///
    /// This is what an [`EndpointId`] is the handle of, and what a peer checks
    /// against it.
    pub fn public_key_blob(&self) -> Vec<u8> {
        let mut blob = self.scheme().scheme_id().to_vec();
        blob.extend_from_slice(&self.public_key_bytes());
        blob
    }

    /// Signs `message` with the identity's key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, MlDsa44KeyError> {
        match self {
            Identity::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            Identity::MlDsa44(key) => key.sign(message),
        }
    }

    /// The Ed25519 secret key, if this is an Ed25519 identity.
    pub fn as_ed25519(&self) -> Option<&SecretKey> {
        match self {
            Identity::Ed25519(key) => Some(key),
            Identity::MlDsa44(_) => None,
        }
    }
}

impl From<SecretKey> for Identity {
    fn from(key: SecretKey) -> Self {
        Identity::Ed25519(key)
    }
}

impl From<MlDsa44SecretKey> for Identity {
    fn from(key: MlDsa44SecretKey) -> Self {
        Identity::MlDsa44(key)
    }
}

/// An ML-DSA-44 (FIPS 204) key pair. It signs with the pure interface and an empty
/// context, and signing is hedged, as for triblespace-core's ML-DSA-44 signer.
#[derive(Clone, derive_more::Debug)]
#[debug("MlDsa44SecretKey({})", self.endpoint_id().fmt_short())]
pub struct MlDsa44SecretKey {
    pair: Arc<PqdsaKeyPair>,
}

/// The ML-DSA-44 key could not be derived, or a signature could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[display("ML-DSA-44 key operation failed")]
pub struct MlDsa44KeyError;

impl std::error::Error for MlDsa44KeyError {}

impl MlDsa44SecretKey {
    /// Derives the key pair from its 32-byte FIPS 204 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, MlDsa44KeyError> {
        let pair =
            PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, seed).map_err(|_| MlDsa44KeyError)?;
        Ok(Self {
            pair: Arc::new(pair),
        })
    }

    /// Takes an already loaded ML-DSA-44 key pair, such as the one inside
    /// triblespace-core's `Signer::MlDsa44`, so a key file validated there serves
    /// as the endpoint identity without exporting its seed.
    ///
    /// A pair of any other parameter set is refused.
    pub fn from_key_pair(pair: PqdsaKeyPair) -> Result<Self, MlDsa44KeyError> {
        if *pair.algorithm() != ML_DSA_44_SIGNING {
            return Err(MlDsa44KeyError);
        }
        Ok(Self {
            pair: Arc::new(pair),
        })
    }

    /// Generates a fresh key pair.
    pub fn generate() -> Result<Self, MlDsa44KeyError> {
        Self::from_seed(&rand::random())
    }

    /// The 1312-byte encoded public key.
    pub fn public_key_bytes(&self) -> &[u8] {
        self.pair.public_key().as_ref()
    }

    /// This key's endpoint id: the handle of its public key.
    pub fn endpoint_id(&self) -> EndpointId {
        EndpointId::from_raw(IdentityScheme::MlDsa44.key_handle(self.public_key_bytes()))
    }

    /// Signs `message`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, MlDsa44KeyError> {
        let mut signature = vec![0; self.pair.algorithm().signature_len()];
        let len = self
            .pair
            .sign(message, &mut signature)
            .map_err(|_| MlDsa44KeyError)?;
        signature.truncate(len);
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ML_DSA_65_SIGNING, ML_DSA_87_SIGNING};

    use super::*;

    #[test]
    fn a_loaded_ml_dsa_44_pair_is_the_same_key() {
        let pair = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let key = MlDsa44SecretKey::from_key_pair(pair).expect("an ML-DSA-44 pair");
        assert_eq!(key.public_key_bytes(), public.as_slice());
        assert_eq!(
            key.endpoint_id(),
            EndpointId::from_raw(IdentityScheme::MlDsa44.key_handle(&public))
        );
    }

    #[test]
    fn a_pair_of_another_parameter_set_is_refused() {
        for algorithm in [&ML_DSA_65_SIGNING, &ML_DSA_87_SIGNING] {
            let pair = PqdsaKeyPair::generate(algorithm).unwrap();
            assert!(MlDsa44SecretKey::from_key_pair(pair).is_err());
        }
    }
}

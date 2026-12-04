//! How a public key becomes an [`EndpointId`].

use std::fmt::{self, Display};

use n0_error::ensure;

use crate::{EndpointId, KeyParsingError, PublicKey};

/// A signature scheme an endpoint can hold its identity key in.
///
/// Each scheme is one exact parameter set, named by the same 16-byte scheme id
/// TribleSpace uses for its `SigningPublicKey` blobs: the scheme id followed by
/// the scheme's canonical public-key bytes. An endpoint's [`EndpointId`] is the
/// BLAKE3 hash of that blob, for every scheme ([`IdentityScheme::key_handle`]).
/// The scheme is part of what is hashed, so an id commits to its scheme; it is
/// never inferred from the 32 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum IdentityScheme {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ML-DSA-44 (FIPS 204), pure, empty context.
    MlDsa44,
}

impl IdentityScheme {
    /// Every scheme this build knows.
    pub const ALL: [IdentityScheme; 2] = [IdentityScheme::Ed25519, IdentityScheme::MlDsa44];

    /// The 16-byte scheme id that opens the scheme's public-key blob
    /// (TribleSpace `SCHEME_ED25519` and `SCHEME_ML_DSA_44`).
    pub const fn scheme_id(self) -> [u8; 16] {
        match self {
            IdentityScheme::Ed25519 => [
                0x25, 0x67, 0x22, 0x57, 0x3D, 0xE2, 0x2B, 0xDD, 0x66, 0x05, 0x8A, 0x08, 0x55, 0x9F,
                0x39, 0xFD,
            ],
            IdentityScheme::MlDsa44 => [
                0x4F, 0x17, 0xCE, 0xBE, 0x3E, 0x21, 0x5C, 0x5F, 0xF2, 0x76, 0xFB, 0xA8, 0x0C, 0xD2,
                0xEA, 0xC2,
            ],
        }
    }

    /// Length of the scheme's canonical public key, in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            IdentityScheme::Ed25519 => 32,
            IdentityScheme::MlDsa44 => 1312,
        }
    }

    /// The scheme's conventional name.
    pub const fn name(self) -> &'static str {
        match self {
            IdentityScheme::Ed25519 => "Ed25519",
            IdentityScheme::MlDsa44 => "ML-DSA-44",
        }
    }

    /// The key's handle: BLAKE3 over the scheme id followed by the key bytes.
    ///
    /// This is the only place the fork computes a key handle. The authority for
    /// the formula is triblespace-core's `SigningPublicKey` blob handle
    /// (`Signer::public_key().get_handle()`); iroh cannot depend on
    /// triblespace-core, so the formula is repeated here, and pinned by the
    /// known-answer tests below and by `handles.rs` in the slice 1 test crate,
    /// which compares it with triblespace-core's own handle for both schemes.
    ///
    /// No check is made that `key` is well formed; see [`Self::endpoint_id`].
    pub fn key_handle(self, key: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.scheme_id());
        hasher.update(key);
        *hasher.finalize().as_bytes()
    }

    /// The [`EndpointId`] of an endpoint whose identity is `key` in this scheme.
    ///
    /// Checks the key's length, and for Ed25519 that it is a point. Whether the
    /// endpoint holds the key is for the TLS handshake to show.
    pub fn endpoint_id(self, key: &[u8]) -> Result<EndpointId, KeyParsingError> {
        ensure!(
            key.len() == self.public_key_len(),
            KeyParsingError::InvalidLength
        );
        if self == IdentityScheme::Ed25519 {
            PublicKey::try_from(key)?;
        }
        Ok(EndpointId::from_raw(self.key_handle(key)))
    }
}

/// A signature did not verify under a typed key, or the key or blob was malformed.
#[cfg(feature = "ml-dsa")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display)]
#[display("signature does not verify under the typed key")]
pub struct TypedSignatureError;

#[cfg(feature = "ml-dsa")]
impl std::error::Error for TypedSignatureError {}

#[cfg(feature = "ml-dsa")]
impl IdentityScheme {
    /// The scheme a typed public-key blob opens with, and the key after it.
    ///
    /// The blob is the scheme id followed by the canonical key, as
    /// [`crate::Identity::public_key_blob`] makes it. The key's length is
    /// checked against the scheme.
    pub fn split_blob(blob: &[u8]) -> Option<(IdentityScheme, &[u8])> {
        let (id, key) = blob.split_at_checked(16)?;
        let scheme = Self::ALL.into_iter().find(|s| s.scheme_id()[..] == id[..])?;
        (key.len() == scheme.public_key_len()).then_some((scheme, key))
    }

    /// Verifies `signature` over `message` under `key` in this scheme.
    ///
    /// Ed25519 uses strict verification; ML-DSA-44 the pure interface with an
    /// empty context, as the TLS verifier and triblespace-core do.
    pub fn verify(
        self,
        key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), TypedSignatureError> {
        match self {
            IdentityScheme::Ed25519 => {
                let key = PublicKey::try_from(key).map_err(|_| TypedSignatureError)?;
                let signature: &[u8; 64] =
                    signature.try_into().map_err(|_| TypedSignatureError)?;
                key.verify(message, &crate::Signature::from_bytes(signature))
                    .map_err(|_| TypedSignatureError)
            }
            IdentityScheme::MlDsa44 => {
                use aws_lc_rs::signature::VerificationAlgorithm;
                if key.len() != self.public_key_len() {
                    return Err(TypedSignatureError);
                }
                aws_lc_rs::signature::ML_DSA_44
                    .verify_sig(key, message, signature)
                    .map_err(|_| TypedSignatureError)
            }
        }
    }
}

impl Display for IdentityScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kat_field(name: &str) -> Vec<u8> {
        let text = include_str!("testdata/keyed_commit_ml_dsa_44.txt");
        let hex = text
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .expect("field present")
            .trim();
        data_encoding::HEXUPPER.decode(hex.as_bytes()).expect("hex")
    }

    /// The KEYED COMMIT fixture (triblespace-rs 0a1e137d,
    /// `signing/keyed_commit_ml_dsa_44.txt`): the ML-DSA-44 key from seed
    /// `[9; 32]` and its handle.
    #[test]
    fn ml_dsa_44_known_answer() {
        let blob = kat_field("key_blob ");
        let handle = kat_field("key_handle ");
        assert_eq!(blob.len(), 16 + 1312);
        assert_eq!(blob[..16], IdentityScheme::MlDsa44.scheme_id());
        let key = &blob[16..];
        assert_eq!(IdentityScheme::MlDsa44.key_handle(key)[..], handle[..]);
        assert_eq!(
            IdentityScheme::MlDsa44.endpoint_id(key).unwrap().as_bytes()[..],
            handle[..]
        );
        assert_eq!(
            data_encoding::HEXUPPER.encode(&handle),
            "E55608373EF8AF1BDDD9967ED9B2C8059AEBEFBBD3F73D12B64216EF789BF7CE"
        );
    }

    /// The Ed25519 key from seed `[7; 32]` (the key triblespace-core's
    /// `ed25519_key_blob_bytes_are_pinned` uses). Its handle was computed by
    /// triblespace-core 0a1e137d, `Signer::Ed25519(..).public_key().get_handle()`,
    /// in the slice 1 test crate (`handles.rs`), which also checks equality live.
    #[test]
    fn ed25519_known_answer() {
        let key = crate::SecretKey::from_bytes(&[7; 32]);
        let handle = IdentityScheme::Ed25519.key_handle(key.public().as_bytes());
        assert_eq!(
            data_encoding::HEXUPPER.encode(&handle),
            "DEC4DF7D5D392280EC46DB6F1C637F3608C8A70DA7176CDAE5DF3C80E450FC78"
        );
        assert_eq!(key.endpoint_id().as_bytes(), &handle);
    }

    #[test]
    fn handle_commits_to_the_scheme() {
        let key = [7u8; 32];
        assert_ne!(
            IdentityScheme::Ed25519.key_handle(&key),
            IdentityScheme::MlDsa44.key_handle(&key)
        );
    }

    #[test]
    fn endpoint_id_checks_length() {
        for scheme in IdentityScheme::ALL {
            let key = vec![0u8; scheme.public_key_len() + 1];
            assert!(scheme.endpoint_id(&key).is_err());
            assert!(
                scheme
                    .endpoint_id(&key[..scheme.public_key_len() - 1])
                    .is_err()
            );
        }
    }
}

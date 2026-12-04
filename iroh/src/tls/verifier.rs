//! TLS 1.3 certificates and handshakes handling.
//!
//! This module handles a verification of a client/server certificate chain
//! and signatures allegedly by the given certificates, or using raw public keys.

use iroh_base::{EndpointId, IdentityScheme, PublicKey, Signature};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme,
    SupportedProtocolVersion,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key},
    pki_types::CertificateDer as Certificate,
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use webpki_types::SubjectPublicKeyInfoDer;

/// The only TLS version we support is 1.3
pub(super) const PROTOCOL_VERSIONS: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];

const ED25519_DALEK: Ed25519Dalek = Ed25519Dalek;
const ML_DSA_44_AWS_LC: MlDsa44AwsLc = MlDsa44AwsLc;
const SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[&ED25519_DALEK, &ML_DSA_44_AWS_LC],
    mapping: &[
        (SignatureScheme::ED25519, &[&ED25519_DALEK]),
        (SignatureScheme::ML_DSA_44, &[&ML_DSA_44_AWS_LC]),
    ],
};

fn alg_id(scheme: IdentityScheme) -> webpki_types::AlgorithmIdentifier {
    match scheme {
        IdentityScheme::MlDsa44 => webpki_types::alg_id::ML_DSA_44,
        _ => webpki_types::alg_id::ED25519,
    }
}

/// The TLS signature scheme an identity of `scheme` signs CertificateVerify with.
pub(super) fn tls_scheme(scheme: IdentityScheme) -> SignatureScheme {
    match scheme {
        IdentityScheme::MlDsa44 => SignatureScheme::ML_DSA_44,
        _ => SignatureScheme::ED25519,
    }
}

/// The RFC 7250 raw public key (an SPKI) presented for `key` under `scheme`.
pub(super) fn spki(scheme: IdentityScheme, key: &[u8]) -> SubjectPublicKeyInfoDer<'static> {
    rustls::sign::public_key_to_spki(&alg_id(scheme), key)
}

/// Reads a presented raw public key as a typed key: the scheme whose exact SPKI
/// encoding it is, and the key bytes. Anything else is `None`.
fn typed_key(spki_der: &[u8]) -> Option<(IdentityScheme, &[u8])> {
    IdentityScheme::ALL.into_iter().find_map(|scheme| {
        let len = scheme.public_key_len();
        let expected = spki(scheme, &vec![0; len]);
        let prefix = expected.len().checked_sub(len)?;
        (spki_der.len() == expected.len() && spki_der[..prefix] == expected[..prefix])
            .then(|| (scheme, &spki_der[prefix..]))
    })
}

/// The endpoint id and scheme a presented raw public key authenticates as: the
/// handle of the typed key. The scheme comes from the key's encoding, never from
/// the 32 id bytes.
pub(crate) fn presented_identity(spki_der: &[u8]) -> Option<(EndpointId, IdentityScheme)> {
    let (scheme, key) = typed_key(spki_der)?;
    Some((scheme.endpoint_id(key).ok()?, scheme))
}

/// The typed public-key blob a presented raw public key carries: the scheme id
/// followed by the canonical key. Its handle is [`presented_identity`]'s id.
pub(crate) fn presented_key_blob(spki_der: &[u8]) -> Option<Vec<u8>> {
    let (scheme, key) = typed_key(spki_der)?;
    let mut blob = scheme.scheme_id().to_vec();
    blob.extend_from_slice(key);
    Some(blob)
}

/// Implementation of the `rustls` certificate verification traits
///
/// Only TLS 1.3 is supported. TLS 1.2 should be disabled in the configuration of `rustls`.
#[derive(Default, Debug)]
pub(super) struct ServerCertificateVerifier;

impl ServerCertVerifier for ServerCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        server_name: &rustls::pki_types::ServerName,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let rustls::pki_types::ServerName::DnsName(dns_name) = server_name else {
            return Err(rustls::Error::UnsupportedNameType);
        };
        let Some(remote_peer_id) = super::name::decode(dns_name.as_ref()) else {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        };

        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        // The presented key must be exactly one scheme's raw public key, and its
        // handle must be the id we dialed. The dialed bytes are never read as a key:
        // the same 32 bytes can be one key's handle and another key's Ed25519 point.
        // Possession of the key is then shown by CertificateVerify.
        match presented_identity(end_entity.as_ref()) {
            Some((presented_id, _)) if presented_id == remote_peer_id => {}
            _ => {
                return Err(rustls::Error::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &SUPPORTED_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Implementation of the `rustls` certificate verification traits.
///
/// Only TLS 1.3 is supported. TLS 1.2 should be disabled in the configuration of `rustls`.
#[derive(Default, Debug)]
pub(super) struct ClientCertificateVerifier;

/// We require one of the following client certificate configurations:
///
/// - a valid raw public key configuration
impl ClientCertVerifier for ClientCertificateVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn verify_client_cert(
        &self,
        end_entity: &Certificate,
        intermediates: &[Certificate],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        // Any client may connect, but only with a typed key we can name it by: its
        // id is the handle of that key. CertificateVerify proves possession.
        if presented_identity(end_entity.as_ref()).is_none() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }

        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &Certificate,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &Certificate,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature_with_raw_key(
            message,
            &SubjectPublicKeyInfoDer::from(cert.as_ref()),
            dss,
            &SUPPORTED_SIG_ALGS,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        SUPPORTED_SIG_ALGS.supported_schemes()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[][..]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct Ed25519Dalek;

impl webpki_types::SignatureVerificationAlgorithm for Ed25519Dalek {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), webpki_types::InvalidSignature> {
        let public_key =
            PublicKey::try_from(public_key).map_err(|_| webpki_types::InvalidSignature)?;
        let signature =
            Signature::try_from(signature).map_err(|_| webpki_types::InvalidSignature)?;
        public_key
            .verify(message, &signature)
            .map_err(|_| webpki_types::InvalidSignature)
    }

    fn public_key_alg_id(&self) -> webpki_types::AlgorithmIdentifier {
        webpki_types::alg_id::ED25519
    }

    fn signature_alg_id(&self) -> webpki_types::AlgorithmIdentifier {
        webpki_types::alg_id::ED25519
    }

    fn fips(&self) -> bool {
        false
    }
}

/// ML-DSA-44 (FIPS 204, pure, empty context) through aws-lc-rs.
#[derive(Debug)]
struct MlDsa44AwsLc;

impl webpki_types::SignatureVerificationAlgorithm for MlDsa44AwsLc {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), webpki_types::InvalidSignature> {
        use aws_lc_rs::signature::VerificationAlgorithm;
        aws_lc_rs::signature::ML_DSA_44
            .verify_sig(public_key, message, signature)
            .map_err(|_| webpki_types::InvalidSignature)
    }

    fn public_key_alg_id(&self) -> webpki_types::AlgorithmIdentifier {
        webpki_types::alg_id::ML_DSA_44
    }

    fn signature_alg_id(&self) -> webpki_types::AlgorithmIdentifier {
        webpki_types::alg_id::ML_DSA_44
    }

    fn fips(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;
    use rustls::pki_types::{ServerName, UnixTime};
    use webpki_types::SignatureVerificationAlgorithm;

    use super::*;
    use crate::identity::MlDsa44SecretKey;

    /// The client-side check alone, as if the server answered whatever we dialed.
    fn server_check(dialed: EndpointId, scheme: IdentityScheme, key: &[u8]) -> bool {
        let cert = Certificate::from(spki(scheme, key).to_vec());
        let name = super::super::name::encode(dialed);
        let name = ServerName::try_from(name.as_str()).unwrap();
        ServerCertificateVerifier
            .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
            .is_ok()
    }

    fn ml(seed: u8) -> MlDsa44SecretKey {
        MlDsa44SecretKey::from_seed(&[seed; 32]).unwrap()
    }

    #[test]
    fn the_handle_of_the_presented_key_is_accepted() {
        let ed = SecretKey::from_bytes(&[7; 32]);
        assert!(server_check(
            ed.endpoint_id(),
            IdentityScheme::Ed25519,
            ed.public().as_bytes()
        ));
        let ml = ml(9);
        assert!(server_check(
            ml.endpoint_id(),
            IdentityScheme::MlDsa44,
            ml.public_key_bytes()
        ));
    }

    #[test]
    fn a_raw_ed25519_key_is_not_its_own_id() {
        let ed = SecretKey::from_bytes(&[7; 32]);
        let raw = EndpointId::from_raw(*ed.public().as_bytes());
        assert!(!server_check(
            raw,
            IdentityScheme::Ed25519,
            ed.public().as_bytes()
        ));
    }

    #[test]
    fn another_key_under_a_handle_is_refused() {
        let claimed = ml(9).endpoint_id();
        let other_ml = ml(11);
        let other_ed = SecretKey::from_bytes(&[12; 32]);
        assert!(!server_check(
            claimed,
            IdentityScheme::MlDsa44,
            other_ml.public_key_bytes()
        ));
        assert!(!server_check(
            claimed,
            IdentityScheme::Ed25519,
            other_ed.public().as_bytes()
        ));
        // The same ML-DSA-44 key bytes cannot be re-presented as another scheme.
        assert!(typed_key(&spki(IdentityScheme::Ed25519, &[0; 1312])).is_none());
    }

    /// Handle bytes that happen to be a valid Ed25519 point do not authenticate a
    /// server presenting that point as an Ed25519 key: the verifier hashes the
    /// presented key; it never reads the dialed bytes as one.
    #[test]
    fn a_point_shaped_handle_does_not_authenticate_as_the_point() {
        let (key, handle) = (0u8..=255)
            .map(ml)
            .map(|k| {
                let h = k.endpoint_id();
                (k, h)
            })
            .find(|(_, h)| h.as_public_key().is_ok())
            .expect("about half of all handles are points");
        assert!(!server_check(
            handle,
            IdentityScheme::Ed25519,
            handle.as_bytes()
        ));
        assert!(server_check(
            handle,
            IdentityScheme::MlDsa44,
            key.public_key_bytes()
        ));
    }

    #[test]
    fn the_presented_key_blob_is_the_identity_blob() {
        use crate::identity::Identity;
        for identity in [
            Identity::from(SecretKey::from_bytes(&[7; 32])),
            Identity::from(ml(9)),
        ] {
            let cert = spki(identity.scheme(), &identity.public_key_bytes());
            assert_eq!(
                presented_key_blob(cert.as_ref()),
                Some(identity.public_key_blob())
            );
            assert_eq!(
                presented_identity(cert.as_ref()),
                Some((identity.endpoint_id(), identity.scheme()))
            );
        }
        assert_eq!(presented_key_blob(&[0x30, 0x03, 0x02, 0x01, 0x00]), None);
    }

    #[test]
    fn the_client_verifier_refuses_keys_it_cannot_name() {
        let ok =
            Certificate::from(spki(IdentityScheme::MlDsa44, ml(9).public_key_bytes()).to_vec());
        assert!(
            ClientCertificateVerifier
                .verify_client_cert(&ok, &[], UnixTime::now())
                .is_ok()
        );
        let untyped = Certificate::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        assert!(
            ClientCertificateVerifier
                .verify_client_cert(&untyped, &[], UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn ml_dsa_44_signatures_verify_and_tampering_fails() {
        let key = ml(9);
        let sig = key.sign(b"certificate verify").unwrap();
        assert_eq!(sig.len(), 2420);
        let alg = MlDsa44AwsLc;
        assert!(
            alg.verify_signature(key.public_key_bytes(), b"certificate verify", &sig)
                .is_ok()
        );
        assert!(
            alg.verify_signature(key.public_key_bytes(), b"certificate verifz", &sig)
                .is_err()
        );
        assert!(
            alg.verify_signature(ml(10).public_key_bytes(), b"certificate verify", &sig)
                .is_err()
        );
    }
}

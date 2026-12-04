use std::sync::Arc;

use iroh_base::{EndpointId, IdentityScheme};
use webpki_types::CertificateDer;

use crate::identity::Identity;

#[derive(Debug)]
pub(super) struct ResolveRawPublicKeyCert {
    key: Arc<rustls::sign::CertifiedKey>,
    /// Our own id; as a server we answer only to a client that names it.
    endpoint_id: EndpointId,
}

impl ResolveRawPublicKeyCert {
    pub(super) fn new(identity: &Identity) -> Self {
        let client_private_key = Arc::new(IrohSigningKey::from(identity.clone()));
        let client_public_key = client_private_key.spki_public_key();
        let client_public_key_as_cert = CertificateDer::from(client_public_key.to_vec());

        let certified_key =
            rustls::sign::CertifiedKey::new(vec![client_public_key_as_cert], client_private_key);

        let key = Arc::new(certified_key);

        Self {
            key,
            endpoint_id: identity.endpoint_id(),
        }
    }
}

impl rustls::client::ResolvesClientCert for ResolveRawPublicKeyCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.key))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

impl rustls::server::ResolvesServerCert for ResolveRawPublicKeyCert {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        // A client names the id it dials in the server name. Answer only to our own
        // id, so a client that dials us by anything else (e.g. a stock client using
        // our raw key) is refused here instead of reaching us under another name.
        let named = client_hello.server_name().and_then(super::name::decode);
        if named != Some(self.endpoint_id) {
            tracing::debug!(?named, "refusing TLS: server name is not our endpoint id");
            return None;
        }
        Some(Arc::clone(&self.key))
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, derive_more::From)]
struct IrohSigningKey {
    #[from]
    identity: Identity,
}

impl IrohSigningKey {
    fn spki_public_key(&self) -> webpki_types::SubjectPublicKeyInfoDer<'static> {
        super::verifier::spki(self.identity.scheme(), &self.identity.public_key_bytes())
    }

    fn tls_scheme(&self) -> rustls::SignatureScheme {
        super::verifier::tls_scheme(self.identity.scheme())
    }
}

impl rustls::sign::SigningKey for IrohSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        if offered.contains(&self.tls_scheme()) {
            Some(Box::new(self.clone()))
        } else {
            None
        }
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        match self.identity.scheme() {
            IdentityScheme::Ed25519 => rustls::SignatureAlgorithm::ED25519,
            // rustls has no SignatureAlgorithm for ML-DSA; its own ML-DSA keys report
            // Unknown(0) too. Only TLS 1.3 is enabled, which selects by scheme.
            _ => rustls::SignatureAlgorithm::Unknown(0),
        }
    }

    fn public_key(&self) -> Option<webpki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(self.spki_public_key())
    }
}

impl rustls::sign::Signer for IrohSigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        match &self.identity {
            Identity::Ed25519(key) => Ok(key.sign(message).to_bytes().to_vec()),
            Identity::MlDsa44(key) => key
                .sign(message)
                .map_err(|err| rustls::Error::General(err.to_string())),
        }
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.tls_scheme()
    }
}

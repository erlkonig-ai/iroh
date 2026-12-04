//! Implements the handshake protocol that authenticates and authorizes clients connecting to the relays.
//!
//! The purpose of the handshake is to
//! 1. Inform the relay of the client's EndpointId
//! 2. Check that the connecting client owns the secret key for its EndpointId ("is authentic"/"authentication")
//! 3. Possibly check that the client has access to this relay, if the relay requires authorization.
//!
//! In this fork an EndpointId is a key handle: BLAKE3 over the typed public-key blob (a 16-byte
//! scheme id followed by the canonical key, Ed25519 or ML-DSA-44). The client sends the blob
//! and a signature in the blob's scheme; the relay checks the signature and registers the client
//! under the blob's handle, never under 32 bytes the client merely names. The domain separation
//! strings differ from stock iroh's, so a signature from one protocol is never accepted by the
//! other, and the protocol is only spoken under its own websocket subprotocol names
//! ([`crate::http::ProtocolVersion`]).
//!
//! Additional complexity comes from the fact that there's two ways that clients can authenticate with
//! relays.
//!
//! One way is via an explicitly sent challenge:
//!
//! 1. Once a websocket connection is opened, a client receives a challenge (the `ServerChallenge` frame)
//! 2. The client sends back what is essentially a signature of that challenge with their secret key
//!    that matches the EndpointId they have, as well as the EndpointId (the `ClientAuth` frame)
//!
//! The second way is very similar to the [Concealed HTTP Auth RFC], and involves send a header that
//! contains a signature of some shared keying material extracted from TLS ([RFC 5705]).
//!
//! The second way can save a full round trip, because the challenge doesn't have to be sent to the client
//! first, however, it won't always work, as it relies on the keying material extraction feature of TLS,
//! which is not available in browsers (but might be in the future?) and might break when there's an
//! HTTPS proxy that doesn't properly deal with this TLS feature.
//!
//! [Concealed HTTP Auth RFC]: https://datatracker.ietf.org/doc/rfc9729/
//! [RFC 5705]: https://datatracker.ietf.org/doc/html/rfc5705
#[cfg(feature = "server")]
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use data_encoding::BASE32HEX_NOPAD as HEX;
#[cfg(not(wasm_browser))]
use http::HeaderValue;
use iroh_base::{EndpointId, Identity, IdentityScheme};
use n0_error::{AnyError, anyerr, e, ensure, stack_error};
use n0_future::{SinkExt, TryStreamExt};
#[cfg(feature = "server")]
use rand::CryptoRng;
use tracing::trace;

use super::{
    common::{FrameType, FrameTypeError},
    streams::BytesStreamSink,
};
use crate::ExportKeyingMaterial;
#[cfg(feature = "server")]
use crate::server::{Access, ClientRequest, DynAccessControl, OnDisconnectGuard};

/// Domain separation string for the [`ServerChallenge`] signature
const DOMAIN_SEP_CHALLENGE: &str = "iroh-relay handshake handle-v1 challenge signature";

/// Domain separation label for [`KeyMaterialClientAuth`]'s use of [`ExportKeyingMaterial`]
#[cfg(not(wasm_browser))]
const DOMAIN_SEP_TLS_EXPORT_LABEL: &[u8] = b"iroh-relay handshake handle-v1";

/// Authentication message from the client.
#[derive(derive_more::Debug, serde::Serialize, serde::Deserialize)]
#[cfg_attr(wasm_browser, allow(unused))]
pub(crate) struct KeyMaterialClientAuth {
    /// The client's typed public-key blob; the client's EndpointId is its handle.
    #[serde(with = "serde_bytes")]
    #[debug("{}", HEX.encode(&key_blob[..key_blob.len().min(20)]))]
    pub(crate) key_blob: Vec<u8>,
    /// A signature, in the blob's scheme, of extracted key material.
    #[serde(with = "serde_bytes")]
    #[debug("{} bytes", signature.len())]
    pub(crate) signature: Vec<u8>,
    /// Part of the extracted key material.
    ///
    /// Allows making sure we have the same underlying key material.
    #[debug("{}", HEX.encode(key_material_suffix))]
    pub(crate) key_material_suffix: [u8; 16],
}

/// A challenge for the client to sign with their secret key for EndpointId authentication.
#[derive(derive_more::Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServerChallenge {
    /// The challenge to sign.
    /// Must be randomly generated with an RNG that is safe to use for crypto.
    #[debug("{}", HEX.encode(challenge))]
    pub(crate) challenge: [u8; 16],
}

/// Authentication message from the client.
///
/// Used when authentication via [`KeyMaterialClientAuth`] didn't work.
#[derive(derive_more::Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClientAuth {
    /// The client's typed public-key blob; the client's `EndpointId` is its handle.
    #[serde(with = "serde_bytes")]
    #[debug("{}", HEX.encode(&key_blob[..key_blob.len().min(20)]))]
    pub(crate) key_blob: Vec<u8>,
    /// A signature, in the blob's scheme, of (a hash of) the [`ServerChallenge`].
    ///
    /// This is what provides the authentication.
    #[serde(with = "serde_bytes")]
    #[debug("{} bytes", signature.len())]
    pub(crate) signature: Vec<u8>,
}

/// Confirmation of successful connection.
#[derive(derive_more::Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServerConfirmsAuth;

/// Denial of connection. The client couldn't be verified as authentic.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ServerDeniesAuth {
    reason: String,
}

/// Trait for getting the frame type tag for a frame.
///
/// Used only in the handshake, as the frame we expect next
/// is fairly stateful.
/// Not used in the send/recv protocol, as any frame is
/// allowed to happen at any time there.
trait Frame {
    /// The frame type this frame is identified by and prefixed with
    const TAG: FrameType;
}

impl<T: Frame> Frame for &T {
    const TAG: FrameType = T::TAG;
}

impl Frame for ServerChallenge {
    const TAG: FrameType = FrameType::ServerChallenge;
}

impl Frame for ClientAuth {
    const TAG: FrameType = FrameType::ClientAuth;
}

impl Frame for ServerConfirmsAuth {
    const TAG: FrameType = FrameType::ServerConfirmsAuth;
}

impl Frame for ServerDeniesAuth {
    const TAG: FrameType = FrameType::ServerDeniesAuth;
}

#[stack_error(derive, add_meta)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum Error {
    /// Error returned from the underlying WebSocket stream during the handshake.
    ///
    /// The concrete error type is `tokio_websockets::Error` on native targets and
    /// `ws_stream_wasm::WsErr` on `wasm_browser` targets. Use [`AnyError::downcast_ref`] to
    /// recover it. Note that the concrete downcast type is not covered by any semver
    /// guarantees and may change between releases.
    #[error("WebSocket error")]
    Websocket { source: AnyError },
    #[error("Handshake stream ended prematurely")]
    UnexpectedEnd {},
    #[error(transparent)]
    FrameTypeError {
        #[error(from)]
        source: FrameTypeError,
    },
    #[error("The relay denied our authentication ({reason})")]
    ServerDeniedAuth { reason: String },
    #[error("Unexpected tag, got {frame_type:?}, but expected one of {expected_types:?}")]
    UnexpectedFrameType {
        frame_type: FrameType,
        expected_types: Vec<FrameType>,
    },
    #[error("Handshake failed while deserializing {frame_type:?} frame")]
    DeserializationError {
        frame_type: FrameType,
        source: AnyError,
    },
    #[cfg(feature = "server")]
    /// Failed to deserialize client auth header
    ClientAuthHeaderInvalid { value: HeaderValue },
    #[error("Signing the relay challenge with our identity failed")]
    SigningFailed {},
}

#[cfg(feature = "server")]
#[stack_error(derive, add_meta)]
#[non_exhaustive]
pub(crate) enum VerificationError {
    #[error("Couldn't export TLS keying material on our end")]
    NoKeyingMaterial,
    #[error(
        "Client didn't extract the same keying material, the suffix mismatched: expected {expected:X?} but got {actual:X?}"
    )]
    MismatchedSuffix {
        expected: [u8; 16],
        actual: [u8; 16],
    },
    #[error("Client key blob is not a known scheme id followed by a key of that scheme's length")]
    KeyBlobMalformed,
    #[error("Client signature for message {message:X?} invalid for endpoint {endpoint_id} ({scheme})")]
    SignatureInvalid {
        #[error(std_err)]
        source: iroh_base::TypedSignatureError,
        message: Vec<u8>,
        scheme: IdentityScheme,
        endpoint_id: EndpointId,
    },
}

/// Checks a signature under a typed key blob, and returns the client's id: the blob's handle.
#[cfg(feature = "server")]
fn verify_typed(
    key_blob: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(EndpointId, IdentityScheme), Box<VerificationError>> {
    let (scheme, key) = IdentityScheme::split_blob(key_blob)
        .ok_or_else(|| Box::new(e!(VerificationError::KeyBlobMalformed)))?;
    let endpoint_id = EndpointId::from_raw(scheme.key_handle(key));
    scheme.verify(key, message, signature).map_err(|err| {
        Box::new(e!(VerificationError::SignatureInvalid {
            source: err,
            message: message.to_vec(),
            scheme,
            endpoint_id
        }))
    })?;
    Ok((endpoint_id, scheme))
}

impl ServerChallenge {
    /// Generates a new challenge.
    #[cfg(feature = "server")]
    pub(crate) fn new<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut challenge = [0u8; 16];
        rng.fill_bytes(&mut challenge);
        Self { challenge }
    }

    /// The actual message bytes to sign (and verify against) for this challenge.
    fn message_to_sign(&self) -> [u8; 32] {
        // We're signing a key instead of the direct challenge.
        // This gives us domain separation protecting from multiple possible attacks,
        // but especially this one:
        // Assume a malicious relay. If the protocol required the client to sign the
        // challenge directly, this would allow the relay to obtain an arbitrary 16-byte
        // signature, if it maliciously choses the challenge instead of generating it
        // randomly.
        // Deriving a key to sign instead mitigates this attack.
        blake3::derive_key(DOMAIN_SEP_CHALLENGE, &self.challenge)
    }
}

impl ClientAuth {
    /// Generates a signature for the given challenge from the server.
    pub(crate) fn new(identity: &Identity, challenge: &ServerChallenge) -> Result<Self, Error> {
        Ok(Self {
            key_blob: identity.public_key_blob(),
            signature: identity
                .sign(&challenge.message_to_sign())
                .map_err(|_| e!(Error::SigningFailed))?,
        })
    }

    /// Verifies this client's authentication given the challenge this was sent in response to,
    /// and returns the client's id and scheme.
    #[cfg(feature = "server")]
    pub(crate) fn verify(
        &self,
        challenge: &ServerChallenge,
    ) -> Result<(EndpointId, IdentityScheme), Box<VerificationError>> {
        verify_typed(&self.key_blob, &challenge.message_to_sign(), &self.signature)
    }
}

#[cfg(not(wasm_browser))]
impl KeyMaterialClientAuth {
    /// Generates a client's authentication, similar to [`ClientAuth`], but by using TLS keying material
    /// instead of a received challenge.
    pub(crate) fn new(identity: &Identity, io: &impl ExportKeyingMaterial) -> Option<Self> {
        let key_material = io.export_keying_material(
            [0u8; 32],
            DOMAIN_SEP_TLS_EXPORT_LABEL,
            // The context is the id the client claims; the server derives it from the blob.
            Some(identity.endpoint_id().as_bytes()),
        )?;
        // We split the export and only sign the first 16 bytes, and
        // pass through the last 16 bytes. See also the note in [Self::verify].
        let (message, suffix) = key_material.split_at(16);
        Some(Self {
            key_blob: identity.public_key_blob(),
            signature: identity.sign(message).ok()?,
            key_material_suffix: suffix.try_into().expect("hardcoded length"),
        })
    }

    /// Generate the base64url-nopad-encoded header value.
    pub(crate) fn into_header_value(self) -> HeaderValue {
        HeaderValue::from_str(
            &data_encoding::BASE64URL_NOPAD
                .encode(&postcard::to_allocvec(&self).expect("encoding never fails")),
        )
        .expect("BASE64URL_NOPAD encoding contained invisible ascii characters")
    }

    /// Verifies this client auth on the server side using the same key material.
    ///
    /// This might return false for a couple of reasons:
    /// 1. The exported keying material might not be the same between both ends of the TLS session
    ///    (e.g. there's an HTTPS proxy in between that doesn't think/care about the TLS keying material exporter).
    ///    This situation is detected when the key material suffix mismatches.
    /// 2. The signature itself doesn't verify.
    #[cfg(feature = "server")]
    pub(crate) fn verify(
        &self,
        io: &impl ExportKeyingMaterial,
    ) -> Result<(EndpointId, IdentityScheme), Box<VerificationError>> {
        let (scheme, key) = IdentityScheme::split_blob(&self.key_blob)
            .ok_or_else(|| Box::new(e!(VerificationError::KeyBlobMalformed)))?;
        let claimed = EndpointId::from_raw(scheme.key_handle(key));
        let key_material = io
            .export_keying_material(
                [0u8; 32],
                DOMAIN_SEP_TLS_EXPORT_LABEL,
                Some(claimed.as_bytes()),
            )
            .ok_or_else(|| e!(VerificationError::NoKeyingMaterial))?;
        // We split the export and only sign the first 16 bytes, and
        // pass through the last 16 bytes.
        // Passing on the suffix helps the verifying end figure out what
        // went wrong: If there's a suffix mismatch, then the exported keying
        // material on both ends wasn't the same - so perhaps there was a
        // TLS proxy in between or similar.
        // If the suffix does match, but the signature doesn't verify, then
        // there must be something wrong with the client's secret key or signature.
        let (message, suffix) = key_material.split_at(16);
        let suffix: [u8; 16] = suffix.try_into().expect("hardcoded length");
        ensure!(
            suffix == self.key_material_suffix,
            VerificationError::MismatchedSuffix {
                expected: self.key_material_suffix,
                actual: suffix
            }
        );
        // NOTE: We don't blake3-hash here as we do it in [`ServerChallenge::message_to_sign`],
        // because we already have a domain separation string and keyed hashing step in
        // the TLS export keying material above.
        verify_typed(&self.key_blob, message, &self.signature)
    }
}

/// Runs the client side of the handshake protocol.
///
/// See the module docs for details on the protocol.
/// This is already after having potentially transferred a [`KeyMaterialClientAuth`],
/// but before having received a response for whether that worked or not.
///
/// This requires access to the client's secret key to sign a challenge.
pub(crate) async fn clientside(
    io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    identity: &Identity,
) -> Result<ServerConfirmsAuth, Error> {
    let (tag, frame) = read_frame(
        io,
        &[
            ServerChallenge::TAG,
            ServerConfirmsAuth::TAG,
            ServerDeniesAuth::TAG,
        ],
    )
    .await?;

    let (tag, frame) = if tag == ServerChallenge::TAG {
        let challenge: ServerChallenge = deserialize_frame(frame)?;

        let client_info = ClientAuth::new(identity, &challenge)?;
        write_frame(io, client_info).await?;

        read_frame(io, &[ServerConfirmsAuth::TAG, ServerDeniesAuth::TAG]).await?
    } else {
        (tag, frame)
    };

    match tag {
        FrameType::ServerConfirmsAuth => {
            let confirmation: ServerConfirmsAuth = deserialize_frame(frame)?;
            Ok(confirmation)
        }
        FrameType::ServerDeniesAuth => {
            let denial: ServerDeniesAuth = deserialize_frame(frame)?;
            Err(e!(Error::ServerDeniedAuth {
                reason: denial.reason
            }))
        }
        _ => unreachable!(),
    }
}

/// Result of a successful authentication handshake.
///
/// This struct represents a client that has successfully authenticated itself to the relay
/// server. The authorization must still be confirmed by calling [`Self::authorize_if`] to
/// complete the protocol and notify the client of success or failure.
#[cfg(feature = "server")]
#[derive(Debug)]
#[must_use = "the protocol is not finished unless `authorize_if` is called"]
pub struct SuccessfulAuthentication {
    /// The authenticated client's id: the handle of the key blob it proved it holds.
    pub client_id: EndpointId,
    /// The scheme of that key.
    pub client_scheme: IdentityScheme,
    /// The authentication mechanism that was used.
    pub mechanism: Mechanism,
}

/// The mechanism that was used for authentication.
#[cfg(feature = "server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mechanism {
    /// Authentication was performed by verifying a signature of a challenge we sent
    SignedChallenge,
    /// Authentication was performed by verifying a signature of shared extracted TLS keying material
    SignedKeyMaterial,
}

/// Runs the server side of the handshaking protocol.
///
/// See the module documentation for an overview of the handshaking protocol.
///
/// This takes `rng` to generate cryptographic randomness for the authentication challenge.
///
/// This also takes the `client_auth_header`, if present, to perform authentication without
/// requiring sending a challenge, saving a round-trip, if possible.
///
/// If this fails, the protocol falls back to doing a normal extra round trip with a challenge.
///
/// The return value [`SuccessfulAuthentication`] still needs to be resolved by calling
/// [`SuccessfulAuthentication::authorize_if`] to finish the whole authorization protocol
/// (otherwise the client won't be notified about auth success or failure).
#[cfg(feature = "server")]
pub async fn serverside(
    io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    client_auth_header: Option<HeaderValue>,
) -> Result<SuccessfulAuthentication, Error> {
    if let Some(client_auth_header) = client_auth_header {
        let client_auth_bytes = data_encoding::BASE64URL_NOPAD
            .decode(client_auth_header.as_ref())
            .map_err(|_| {
                e!(Error::ClientAuthHeaderInvalid {
                    value: client_auth_header.clone()
                })
            })?;

        let client_auth: KeyMaterialClientAuth =
            postcard::from_bytes(&client_auth_bytes).map_err(|_| {
                e!(Error::ClientAuthHeaderInvalid {
                    value: client_auth_header.clone()
                })
            })?;

        if let Ok((client_id, client_scheme)) = client_auth.verify(io) {
            trace!(%client_id, %client_scheme, "authentication succeeded via keying material");
            return Ok(SuccessfulAuthentication {
                client_id,
                client_scheme,
                mechanism: Mechanism::SignedKeyMaterial,
            });
        }
        // Verification not succeeding is part of normal operation: The TLS exporter isn't required to match.
        // We'll fall back to verification that takes another round trip more time.
    }

    let challenge = ServerChallenge::new(&mut rand::rng());
    write_frame(io, &challenge).await?;

    let (_, frame) = read_frame(io, &[ClientAuth::TAG]).await?;
    let client_auth: ClientAuth = deserialize_frame(frame)?;

    match client_auth.verify(&challenge) {
        Err(err) => {
            trace!(?err, "authentication failed");
            let denial = ServerDeniesAuth {
                reason: "signature invalid".into(),
            };
            write_frame(io, denial.clone()).await?;
            Err(e!(Error::ServerDeniedAuth {
                reason: denial.reason
            }))
        }
        Ok((client_id, client_scheme)) => {
            trace!(%client_id, %client_scheme, "authentication succeeded via challenge");
            Ok(SuccessfulAuthentication {
                client_id,
                client_scheme,
                mechanism: Mechanism::SignedChallenge,
            })
        }
    }
}

#[cfg(feature = "server")]
impl SuccessfulAuthentication {
    /// Authorizes a [`ClientRequest`] and completes the authorization protocol.
    ///
    /// This invokes [`AccessControl::on_connect`] with the [`ClientRequest`] and informs the client about the
    /// authorization decision.
    ///
    /// Returns [`OnDisconnectGuard`] in case the authorization was successful and the confirmation
    /// message was sent to the client. The handshake protocol is now complete.
    ///
    /// Returns an error if the authorization failed or if the confirmation message could not be sent.
    ///
    /// [`AccessControl::on_connect`]: crate::server::AccessControl::on_connect
    pub async fn authorize_with(
        self,
        request: &ClientRequest,
        access_control: &Arc<dyn DynAccessControl>,
        io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    ) -> Result<OnDisconnectGuard, Error> {
        match access_control.on_connect(request).await {
            Access::Allow => {
                let guard = OnDisconnectGuard::for_access_control(access_control.clone(), request);
                self.accept(io).await?;
                Ok(guard)
            }
            Access::Deny { reason } => Err(self.deny(reason, io).await),
        }
    }
    /// Completes the authorization protocol by notifying the client of success or failure.
    ///
    /// After a client has been successfully authenticated via [`serverside`], the server must
    /// decide whether to authorize the client (allow access) or deny it. This method sends
    /// the authorization decision to the client and completes the handshake protocol.
    ///
    /// # Arguments
    /// * `access` - Whether to grant access to the authenticated client
    /// * `io` - The WebSocket stream to send the authorization response on
    ///
    /// # Returns
    /// * `Ok(EndpointId)` - The client's id if authorization was granted
    /// * `Err(Error)` - If authorization was denied or communication failed
    pub async fn authorize_if(
        self,
        access: Access,
        io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    ) -> Result<EndpointId, Error> {
        match access {
            Access::Allow => self.accept(io).await,
            Access::Deny { reason } => Err(self.deny(reason, io).await),
        }
    }

    async fn accept(
        self,
        io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    ) -> Result<EndpointId, Error> {
        trace!("authorizing client");
        write_frame(io, ServerConfirmsAuth).await?;
        Ok(self.client_id)
    }

    async fn deny(
        self,
        reason: Option<String>,
        io: &mut (impl BytesStreamSink + ExportKeyingMaterial),
    ) -> Error {
        trace!("denying client auth");
        let reason = reason.unwrap_or_else(|| "not authorized".into());
        let denial = ServerDeniesAuth { reason };
        match write_frame(io, denial.clone()).await {
            Err(err) => err,
            Ok(()) => e!(Error::ServerDeniedAuth {
                reason: denial.reason
            }),
        }
    }
}

async fn write_frame<F: serde::Serialize + Frame>(
    io: &mut impl BytesStreamSink,
    frame: F,
) -> Result<(), Error> {
    let mut bytes = BytesMut::new();
    trace!(frame_type = ?F::TAG, "Writing frame");
    F::TAG.write_to(&mut bytes);
    let bytes = postcard::to_io(&frame, bytes.writer())
        .expect("serialization failed") // buffer can't become "full" without being a critical failure, datastructures shouldn't ever fail serialization
        .into_inner()
        .freeze();
    io.send(bytes)
        .await
        .map_err(|err| e!(Error::Websocket, anyerr!(err)))?;
    io.flush()
        .await
        .map_err(|err| e!(Error::Websocket, anyerr!(err)))?;
    Ok(())
}

async fn read_frame(
    io: &mut impl BytesStreamSink,
    expected_types: &[FrameType],
) -> Result<(FrameType, Bytes), Error> {
    let mut payload = io
        .try_next()
        .await
        .map_err(|err| e!(Error::Websocket, anyerr!(err)))?
        .ok_or_else(|| e!(Error::UnexpectedEnd))?;

    let frame_type = FrameType::from_bytes(&mut payload)?;
    trace!(?frame_type, "Reading frame");
    ensure!(
        expected_types.contains(&frame_type),
        Error::UnexpectedFrameType {
            frame_type,
            expected_types: expected_types.to_vec()
        }
    );

    Ok((frame_type, payload))
}

fn deserialize_frame<F: Frame + serde::de::DeserializeOwned>(frame: Bytes) -> Result<F, Error> {
    postcard::from_bytes(&frame).map_err(|err| {
        e!(Error::DeserializationError {
            frame_type: F::TAG,
            source: anyerr!(err)
        })
    })
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use bytes::BytesMut;
    use iroh_base::{EndpointId, Identity, IdentityScheme, MlDsa44SecretKey, SecretKey};
    use n0_error::{AnyError, Result, StackResultExt, StdResultExt};
    use n0_future::{Sink, SinkExt, Stream, TryStreamExt};
    use n0_tracing_test::traced_test;
    use rand::{RngExt, SeedableRng};
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    use tracing::{Instrument, info_span};

    use super::{
        ClientAuth, KeyMaterialClientAuth, Mechanism, ServerChallenge, ServerConfirmsAuth,
    };
    use crate::{ExportKeyingMaterial, server::Access};

    struct TestKeyingMaterial<IO> {
        shared_secret: Option<u64>,
        inner: IO,
    }

    trait WithTlsSharedSecret: Sized {
        fn with_shared_secret(self, shared_secret: Option<u64>) -> TestKeyingMaterial<Self>;
    }

    impl<T: Sized> WithTlsSharedSecret for T {
        fn with_shared_secret(self, shared_secret: Option<u64>) -> TestKeyingMaterial<Self> {
            TestKeyingMaterial {
                shared_secret,
                inner: self,
            }
        }
    }

    impl<IO> ExportKeyingMaterial for TestKeyingMaterial<IO> {
        fn export_keying_material<T: AsMut<[u8]>>(
            &self,
            mut output: T,
            label: &[u8],
            context: Option<&[u8]>,
        ) -> Option<T> {
            // we simulate something like exporting keying material using blake3

            let label_key = blake3::hash(label);
            let context_key = blake3::keyed_hash(label_key.as_bytes(), context.unwrap_or(&[]));
            let mut hasher = blake3::Hasher::new_keyed(context_key.as_bytes());
            hasher.update(&self.shared_secret?.to_le_bytes());
            hasher.finalize_xof().fill(output.as_mut());

            Some(output)
        }
    }

    impl<V, IO: Stream<Item = V> + Unpin> Stream for TestKeyingMaterial<IO> {
        type Item = V;

        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::pin::Pin::new(&mut self.inner).poll_next(cx)
        }
    }

    impl<V, E, IO: Sink<V, Error = E> + Unpin> Sink<V> for TestKeyingMaterial<IO> {
        type Error = E;

        fn poll_ready(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::pin::Pin::new(&mut self.inner).poll_ready(cx)
        }

        fn start_send(mut self: std::pin::Pin<&mut Self>, item: V) -> Result<(), Self::Error> {
            std::pin::Pin::new(&mut self.inner).start_send(item)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_close(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::pin::Pin::new(&mut self.inner).poll_close(cx)
        }
    }

    async fn simulate_handshake(
        identity: impl Into<Identity>,
        client_shared_secret: Option<u64>,
        server_shared_secret: Option<u64>,
        restricted_to: Option<EndpointId>,
    ) -> (Result<ServerConfirmsAuth>, Result<(EndpointId, Mechanism)>) {
        let identity = identity.into();
        let secret_key = &identity;
        // ML-DSA-44 frames are a few KiB.
        let (client, server) = tokio::io::duplex(16 * 1024);

        let mut client_io = Framed::new(client, LengthDelimitedCodec::new())
            .map_ok(BytesMut::freeze)
            .map_err(AnyError::from_std)
            .sink_map_err(AnyError::from_std)
            .with_shared_secret(client_shared_secret);
        let mut server_io = Framed::new(server, LengthDelimitedCodec::new())
            .map_ok(BytesMut::freeze)
            .map_err(AnyError::from_std)
            .sink_map_err(AnyError::from_std)
            .with_shared_secret(server_shared_secret);

        let client_auth_header = KeyMaterialClientAuth::new(secret_key, &client_io)
            .map(KeyMaterialClientAuth::into_header_value);

        n0_future::future::zip(
            async {
                super::clientside(&mut client_io, secret_key)
                    .await
                    .context("clientside")
            }
            .instrument(info_span!("clientside")),
            async {
                let auth_n = super::serverside(&mut server_io, client_auth_header)
                    .await
                    .context("serverside")?;
                let mechanism = auth_n.mechanism;
                let is_authorized = match restricted_to.is_none_or(|key| key == auth_n.client_id) {
                    true => Access::Allow,
                    false => Access::Deny { reason: None },
                };
                let key = auth_n.authorize_if(is_authorized, &mut server_io).await?;
                Ok((key, mechanism))
            }
            .instrument(info_span!("serverside")),
        )
        .await
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_via_shared_secrets() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

        let secret_key = SecretKey::from_bytes(&rng.random());
        let (client, server) = simulate_handshake(secret_key.clone(), Some(42), Some(42), None).await;
        client?;
        let (public_key, auth) = server?;
        assert_eq!(public_key, secret_key.endpoint_id());
        assert_eq!(auth, Mechanism::SignedKeyMaterial); // it got verified via shared key material
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_via_challenge() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

        let secret_key = SecretKey::from_bytes(&rng.random());
        let (client, server) = simulate_handshake(secret_key.clone(), None, None, None).await;
        client?;
        let (public_key, auth) = server?;
        assert_eq!(public_key, secret_key.endpoint_id());
        assert_eq!(auth, Mechanism::SignedChallenge);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_mismatching_shared_secrets() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);

        let secret_key = SecretKey::from_bytes(&rng.random());
        // mismatching shared secrets *might* happen with HTTPS proxies that don't also middle-man the shared secret
        let (client, server) = simulate_handshake(secret_key.clone(), Some(10), Some(99), None).await;
        client?;
        let (public_key, auth) = server?;
        assert_eq!(public_key, secret_key.endpoint_id());
        assert_eq!(auth, Mechanism::SignedChallenge);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_challenge_fallback() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        // clients might not have access to shared secrets
        let (client, server) = simulate_handshake(secret_key.clone(), None, Some(99), None).await;
        client?;
        let (public_key, auth) = server?;
        assert_eq!(public_key, secret_key.endpoint_id());
        assert_eq!(auth, Mechanism::SignedChallenge);
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_with_auth_positive() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let public_key = secret_key.endpoint_id();
        let (client, server) = simulate_handshake(secret_key.clone(), None, None, Some(public_key)).await;
        client?;
        let (public_key, _) = server?;
        assert_eq!(public_key, secret_key.endpoint_id());
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_with_auth_negative() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let public_key = secret_key.endpoint_id();
        let wrong_secret_key = SecretKey::from_bytes(&rng.random());
        let (client, server) =
            simulate_handshake(wrong_secret_key.clone(), None, None, Some(public_key)).await;
        assert!(client.is_err());
        assert!(server.is_err());
        Ok(())
    }

    #[tokio::test]
    #[traced_test]
    async fn test_handshake_via_shared_secret_with_auth_negative() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let public_key = secret_key.endpoint_id();
        let wrong_secret_key = SecretKey::from_bytes(&rng.random());
        let (client, server) =
            simulate_handshake(wrong_secret_key.clone(), Some(42), Some(42), Some(public_key)).await;
        assert!(client.is_err());
        assert!(server.is_err());
        Ok(())
    }

    #[test]
    fn test_client_auth_roundtrip() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let challenge = ServerChallenge::new(&mut rng);
        let client_auth = ClientAuth::new(&secret_key.clone().into(), &challenge)?;

        let bytes = postcard::to_allocvec(&client_auth).anyerr()?;
        let decoded: ClientAuth = postcard::from_bytes(&bytes).anyerr()?;

        assert_eq!(client_auth.key_blob, decoded.key_blob);
        assert_eq!(client_auth.signature, decoded.signature);

        Ok(())
    }

    #[test]
    fn test_km_client_auth_roundtrip() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let client_auth = KeyMaterialClientAuth::new(
            &secret_key.into(),
            &TestKeyingMaterial {
                inner: (),
                shared_secret: Some(42),
            },
        )
        .anyerr()?;

        let bytes = postcard::to_allocvec(&client_auth).anyerr()?;
        let decoded: KeyMaterialClientAuth = postcard::from_bytes(&bytes).anyerr()?;

        assert_eq!(client_auth.key_blob, decoded.key_blob);
        assert_eq!(client_auth.signature, decoded.signature);

        Ok(())
    }

    #[test]
    fn test_challenge_verification() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let challenge = ServerChallenge::new(&mut rng);
        let client_auth = ClientAuth::new(&secret_key.clone().into(), &challenge)?;
        assert!(client_auth.verify(&challenge).is_ok());

        Ok(())
    }

    #[test]
    fn test_key_material_verification() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let secret_key = SecretKey::from_bytes(&rng.random());
        let io = TestKeyingMaterial {
            inner: (),
            shared_secret: Some(42),
        };
        let client_auth = KeyMaterialClientAuth::new(&secret_key.into(), &io).anyerr()?;
        assert!(client_auth.verify(&io).is_ok());

        Ok(())
    }

    fn ml(seed: u8) -> MlDsa44SecretKey {
        MlDsa44SecretKey::from_seed(&[seed; 32]).expect("seed")
    }

    /// An ML-DSA-44 client registers under the handle of its key blob, by either mechanism.
    #[tokio::test]
    #[traced_test]
    async fn test_ml_dsa_44_handshake_both_mechanisms() -> Result {
        let key = ml(9);
        let id = key.endpoint_id();
        for (client_secret, server_secret, expected) in [
            (Some(42), Some(42), Mechanism::SignedKeyMaterial),
            (None, None, Mechanism::SignedChallenge),
            (Some(10), Some(99), Mechanism::SignedChallenge),
        ] {
            let (client, server) =
                simulate_handshake(key.clone(), client_secret, server_secret, None).await;
            client?;
            let (seen, mechanism) = server?;
            assert_eq!(seen, id);
            assert_eq!(mechanism, expected);
        }
        Ok(())
    }

    /// The Ed25519 client registers under its key handle, not its raw key.
    #[tokio::test]
    #[traced_test]
    async fn test_ed25519_registers_under_handle_not_raw_key() -> Result {
        let key = SecretKey::from_bytes(&[7; 32]);
        let (client, server) = simulate_handshake(key.clone(), None, None, None).await;
        client?;
        let (seen, _) = server?;
        assert_eq!(seen, key.endpoint_id());
        assert_ne!(seen.as_bytes(), key.public().as_bytes());
        Ok(())
    }

    /// A signature made for one challenge does not answer another.
    #[test]
    fn test_replayed_challenge_signature_is_refused() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        for identity in [Identity::from(ml(9)), Identity::from(SecretKey::from_bytes(&[7; 32]))] {
            let first = ServerChallenge::new(&mut rng);
            let second = ServerChallenge::new(&mut rng);
            let auth = ClientAuth::new(&identity, &first)?;
            assert!(auth.verify(&first).is_ok());
            assert!(auth.verify(&second).is_err());
        }
        Ok(())
    }

    /// Naming someone else's key blob, with a signature from one's own key, is refused, for
    /// every pair of schemes; so is a blob that is not a scheme id and a key of its length.
    #[test]
    fn test_someone_elses_key_blob_is_refused() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let victims = [Identity::from(ml(9)), Identity::from(SecretKey::from_bytes(&[7; 32]))];
        let attackers = [Identity::from(ml(11)), Identity::from(SecretKey::from_bytes(&[12; 32]))];
        let io = TestKeyingMaterial {
            inner: (),
            shared_secret: Some(42),
        };
        for victim in &victims {
            for attacker in &attackers {
                let challenge = ServerChallenge::new(&mut rng);
                let mut auth = ClientAuth::new(attacker, &challenge)?;
                auth.key_blob = victim.public_key_blob();
                assert!(auth.verify(&challenge).is_err());

                let mut km = KeyMaterialClientAuth::new(attacker, &io).anyerr()?;
                km.key_blob = victim.public_key_blob();
                assert!(km.verify(&io).is_err());
            }
        }
        let challenge = ServerChallenge::new(&mut rng);
        let mut auth = ClientAuth::new(&victims[0], &challenge)?;
        auth.key_blob.pop();
        assert!(auth.verify(&challenge).is_err());
        auth.key_blob = victims[0].public_key_bytes();
        assert!(auth.verify(&challenge).is_err());
        Ok(())
    }

    /// A stock iroh-relay v1 signature (raw Ed25519 key, stock domain separation) is not a
    /// valid answer here, even with the right key blob.
    #[test]
    fn test_stock_domain_signature_is_refused() -> Result {
        let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0u64);
        let key = SecretKey::from_bytes(&[7; 32]);
        let challenge = ServerChallenge::new(&mut rng);
        let stock_message =
            blake3::derive_key("iroh-relay handshake v1 challenge signature", &challenge.challenge);
        let auth = ClientAuth {
            key_blob: Identity::from(key.clone()).public_key_blob(),
            signature: key.sign(&stock_message).to_bytes().to_vec(),
        };
        assert!(auth.verify(&challenge).is_err());
        assert_eq!(
            IdentityScheme::split_blob(&auth.key_blob).map(|(s, _)| s),
            Some(IdentityScheme::Ed25519)
        );
        Ok(())
    }
}

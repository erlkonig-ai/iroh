//! Signed address statements: where an endpoint can be reached, signed by its own key.
//!
//! An [`EndpointId`] is the handle of a typed public key (see
//! [`IdentityScheme::key_handle`]). pkarr cannot carry that: a pkarr packet is named by
//! a raw Ed25519 key and holds a 64-byte signature in at most 1104 bytes, while an
//! ML-DSA-44 key is 1312 bytes and its signature 2420. An address statement is the
//! replacement: a self-contained byte string that anyone holding it can check against
//! the endpoint id they asked for, wherever the bytes came from (an HTTP directory, a
//! DHT, a pile, a file). Its encoding does not depend on how it travels.
//!
//! # Layout
//!
//! All integers big-endian.
//!
//! ```text
//! kind        16  ADDRESS_STATEMENT_KIND
//! issued_at    8  microseconds since the Unix epoch, chosen by the signer
//! expires_at   8  microseconds since the Unix epoch
//! key_len      2  length of the key blob
//! key blob     *  16-byte scheme id, then the scheme's canonical public key
//! attr_count   2  number of address attributes
//! attrs        *  each: 2-byte length, then UTF-8 `key=value`
//!                 (`relay=<url>`, `addr=<socket or custom addr>`, `user-data=<text>`,
//!                 the same attributes iroh's pkarr records carry)
//! signature    *  the scheme's signature over every byte before it; its length is
//!                 fixed by the scheme and it runs to the end
//! ```
//!
//! The statement names its endpoint only through the key blob: the endpoint id is the
//! blob's handle. Domain separation is the kind, a fresh 16-byte id nothing else signs
//! under, so a signature over a statement cannot stand for a TLS handshake, a relay
//! registration or a TribleSpace record, and none of those can stand for a statement.
//!
//! # What a statement is, and is not
//!
//! It is the signer's claim of where it can be reached between `issued_at` and
//! `expires_at`. It authorizes nothing: the TLS handshake still proves the key, and
//! whatever runs over the connection still decides what the peer may do.
//!
//! `issued_at` is the statement's version. A directory keeps, per endpoint, the
//! statements with the greatest `issued_at` it has verified ([`AddressDirectory`]); the
//! order comes from the signed body, never from arrival order or the directory's clock,
//! so a directory cannot make an older statement newer. It can still withhold a
//! statement, or serve an older one that has not expired. A returning reader keeps the
//! greatest `issued_at` it has accepted and refuses anything older ([`select`]). A cold
//! reader, with no earlier knowledge of the endpoint, cannot tell; expiry bounds how old
//! such a statement can be, and [`MAX_STATEMENT_LIFETIME`] bounds expiry. Two different
//! statements with the same `issued_at` are kept and served side by side, and a reader
//! refuses both ([`SelectError::Conflict`]).

use std::{collections::BTreeMap, fmt, str::FromStr};

use iroh_base::{CustomAddr, EndpointId, Identity, IdentityScheme, TransportAddr};
use url::Url;

use crate::endpoint_info::{EndpointData, EndpointInfo, UserData};

/// The 16 bytes every address statement opens with, and the domain its signature is in.
///
/// Minted with `trible genid` on 2026-12-04: `5237D5773386B7B7D9529632F95C0D9C`.
pub const ADDRESS_STATEMENT_KIND: [u8; 16] = [
    0x52, 0x37, 0xD5, 0x77, 0x33, 0x86, 0xB7, 0xB7, 0xD9, 0x52, 0x96, 0x32, 0xF9, 0x5C, 0x0D, 0x9C,
];

/// The longest a statement may claim to be valid: one hour, in microseconds.
///
/// A reader refuses a statement whose `expires_at - issued_at` is longer. This is what
/// bounds how stale a replayed statement can be for a reader who knows nothing else.
pub const MAX_STATEMENT_LIFETIME: u64 = 60 * 60 * 1_000_000;

/// How far in the future `issued_at` may lie before a reader refuses it, in
/// microseconds: one minute of clock skew.
pub const MAX_CLOCK_SKEW: u64 = 60 * 1_000_000;

/// The largest statement accepted, in bytes.
///
/// An ML-DSA-44 statement with no attributes is 3784 bytes.
pub const MAX_STATEMENT_BYTES: usize = 8 * 1024;

const HEADER_LEN: usize = 16 + 8 + 8;

/// Length of a scheme's signature, in bytes.
fn signature_len(scheme: IdentityScheme) -> usize {
    match scheme {
        IdentityScheme::Ed25519 => 64,
        IdentityScheme::MlDsa44 => 2420,
        // `IdentityScheme` is non-exhaustive; a scheme this module does not know has no
        // statements yet.
        #[allow(unreachable_patterns)]
        _ => usize::MAX,
    }
}

/// Why an address statement was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    /// The bytes are not a statement: too short, too long, a wrong kind, or lengths that
    /// do not add up.
    Malformed(&'static str),
    /// The key blob names no scheme this build knows, or its key has the wrong length.
    UnsupportedKey,
    /// The statement is for another endpoint: its key blob's handle is not the id asked
    /// for.
    WrongEndpoint {
        /// The id the reader asked for.
        expected: EndpointId,
        /// The handle of the key in the statement.
        found: EndpointId,
    },
    /// The signature does not verify under the statement's key.
    BadSignature,
    /// `expires_at` is not after `issued_at`, or the gap is longer than
    /// [`MAX_STATEMENT_LIFETIME`].
    BadLifetime,
    /// `issued_at` lies more than [`MAX_CLOCK_SKEW`] after the reader's clock.
    NotYetValid,
    /// The reader's clock is at or after `expires_at`.
    Expired,
    /// An address attribute is not UTF-8.
    BadAttribute,
}

impl fmt::Display for StatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "malformed address statement: {why}"),
            Self::UnsupportedKey => write!(f, "address statement key has no supported scheme"),
            Self::WrongEndpoint { expected, found } => write!(
                f,
                "address statement is for {}, not {}",
                found.fmt_short(),
                expected.fmt_short()
            ),
            Self::BadSignature => write!(f, "address statement signature does not verify"),
            Self::BadLifetime => write!(f, "address statement lifetime is empty or too long"),
            Self::NotYetValid => write!(f, "address statement is issued in the future"),
            Self::Expired => write!(f, "address statement has expired"),
            Self::BadAttribute => write!(f, "address statement attribute is not UTF-8"),
        }
    }
}

impl std::error::Error for StatementError {}

/// Signing failed: the identity could not sign, or the statement would be too large.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignStatementError {
    /// The identity's signer refused.
    Signer,
    /// `expires_at` is not after `issued_at`, or the lifetime is above
    /// [`MAX_STATEMENT_LIFETIME`].
    BadLifetime,
    /// Too many attributes, an attribute over 65535 bytes, or a statement over
    /// [`MAX_STATEMENT_BYTES`].
    TooLarge,
}

impl fmt::Display for SignStatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signer => write!(f, "the identity could not sign the address statement"),
            Self::BadLifetime => write!(f, "address statement lifetime is empty or too long"),
            Self::TooLarge => write!(f, "address statement is too large"),
        }
    }
}

impl std::error::Error for SignStatementError {}

/// An address statement whose signature has been checked.
///
/// Only [`AddressStatement::sign`] and [`AddressStatement::verify`] make one.
#[derive(Clone, PartialEq, Eq)]
pub struct AddressStatement {
    bytes: Vec<u8>,
    endpoint_id: EndpointId,
    scheme: IdentityScheme,
    issued_at: u64,
    expires_at: u64,
    attrs: Vec<String>,
}

impl fmt::Debug for AddressStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressStatement")
            .field("endpoint_id", &self.endpoint_id)
            .field("scheme", &self.scheme)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("attrs", &self.attrs)
            .finish()
    }
}

impl AddressStatement {
    /// Signs a statement that `data`'s addresses reach `identity`'s endpoint from
    /// `issued_at` until `expires_at` (microseconds since the Unix epoch).
    pub fn sign(
        identity: &Identity,
        data: &EndpointData,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<Self, SignStatementError> {
        if expires_at <= issued_at || expires_at - issued_at > MAX_STATEMENT_LIFETIME {
            return Err(SignStatementError::BadLifetime);
        }
        let key = identity.public_key_blob();
        let attrs = data_to_attrs(data);
        let mut bytes = Vec::with_capacity(HEADER_LEN + key.len() + 2560);
        bytes.extend_from_slice(&ADDRESS_STATEMENT_KIND);
        bytes.extend_from_slice(&issued_at.to_be_bytes());
        bytes.extend_from_slice(&expires_at.to_be_bytes());
        put_len(&mut bytes, key.len())?;
        bytes.extend_from_slice(&key);
        put_len(&mut bytes, attrs.len())?;
        for attr in &attrs {
            put_len(&mut bytes, attr.len())?;
            bytes.extend_from_slice(attr.as_bytes());
        }
        let signature = identity
            .sign(&bytes)
            .map_err(|_| SignStatementError::Signer)?;
        bytes.extend_from_slice(&signature);
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(SignStatementError::TooLarge);
        }
        Ok(Self {
            bytes,
            endpoint_id: identity.endpoint_id(),
            scheme: identity.scheme(),
            issued_at,
            expires_at,
            attrs,
        })
    }

    /// Checks `bytes` as a statement for `expected`, valid at `now` (microseconds since
    /// the Unix epoch).
    ///
    /// The key blob must hash to `expected`, the signature must verify under it, and
    /// `now` must lie in `[issued_at - MAX_CLOCK_SKEW, expires_at)`.
    pub fn verify(bytes: &[u8], expected: EndpointId, now: u64) -> Result<Self, StatementError> {
        let statement = Self::verify_signed(bytes)?;
        if statement.endpoint_id != expected {
            return Err(StatementError::WrongEndpoint {
                expected,
                found: statement.endpoint_id,
            });
        }
        statement.check_time(now)?;
        Ok(statement)
    }

    /// Checks the encoding, the lifetime bound and the signature, but neither which
    /// endpoint the statement is for nor the time.
    pub fn verify_signed(bytes: &[u8]) -> Result<Self, StatementError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(StatementError::Malformed("longer than MAX_STATEMENT_BYTES"));
        }
        let mut reader = Reader { bytes, at: 0 };
        let kind = reader.take(16)?;
        if kind != ADDRESS_STATEMENT_KIND {
            return Err(StatementError::Malformed("not an address statement"));
        }
        let issued_at = reader.u64()?;
        let expires_at = reader.u64()?;
        let key_len = reader.u16()? as usize;
        let key_blob = reader.take(key_len)?;
        let (scheme, key) =
            IdentityScheme::split_blob(key_blob).ok_or(StatementError::UnsupportedKey)?;
        let attr_count = reader.u16()?;
        let mut attrs = Vec::with_capacity(attr_count as usize);
        for _ in 0..attr_count {
            let len = reader.u16()? as usize;
            let attr =
                std::str::from_utf8(reader.take(len)?).map_err(|_| StatementError::BadAttribute)?;
            attrs.push(attr.to_string());
        }
        let signed_len = reader.at;
        let signature = &bytes[signed_len..];
        if signature.len() != signature_len(scheme) {
            return Err(StatementError::Malformed(
                "signature length is not the scheme's",
            ));
        }
        if expires_at <= issued_at || expires_at - issued_at > MAX_STATEMENT_LIFETIME {
            return Err(StatementError::BadLifetime);
        }
        scheme
            .verify(key, &bytes[..signed_len], signature)
            .map_err(|_| StatementError::BadSignature)?;
        Ok(Self {
            bytes: bytes.to_vec(),
            endpoint_id: EndpointId::from_raw(scheme.key_handle(key)),
            scheme,
            issued_at,
            expires_at,
            attrs,
        })
    }

    /// Whether the statement is valid at `now`: not issued more than
    /// [`MAX_CLOCK_SKEW`] in the future, and not expired.
    pub fn check_time(&self, now: u64) -> Result<(), StatementError> {
        if self.issued_at > now.saturating_add(MAX_CLOCK_SKEW) {
            return Err(StatementError::NotYetValid);
        }
        if now >= self.expires_at {
            return Err(StatementError::Expired);
        }
        Ok(())
    }

    /// The statement's exact bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The endpoint the statement is for: the handle of its key.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }

    /// The scheme of the key that signed it.
    pub fn scheme(&self) -> IdentityScheme {
        self.scheme
    }

    /// When the signer issued it, in microseconds since the Unix epoch. This is the
    /// statement's version.
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// When it stops being valid, in microseconds since the Unix epoch.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The address attributes, as signed.
    pub fn attrs(&self) -> &[String] {
        &self.attrs
    }

    /// The addresses as an [`EndpointInfo`].
    ///
    /// Attributes this build does not know, and values that do not parse, are skipped,
    /// so a later signer can add attributes without breaking older readers.
    pub fn endpoint_info(&self) -> EndpointInfo {
        let mut data = EndpointData::default();
        let mut addrs = Vec::new();
        for attr in &self.attrs {
            let Some((key, value)) = attr.split_once('=') else {
                continue;
            };
            match key {
                "relay" => {
                    if let Ok(url) = Url::parse(value) {
                        addrs.push(TransportAddr::Relay(url.into()));
                    }
                }
                "addr" => {
                    if let Ok(addr) = std::net::SocketAddr::from_str(value) {
                        addrs.push(TransportAddr::Ip(addr));
                    } else if let Ok(addr) = CustomAddr::from_str(value) {
                        addrs.push(TransportAddr::Custom(addr));
                    }
                }
                "user-data" => {
                    if data.user_data().is_none() {
                        data.set_user_data(UserData::from_str(value).ok());
                    }
                }
                _ => {}
            }
        }
        data.add_addrs(addrs);
        EndpointInfo::from_parts(self.endpoint_id, data)
    }
}

fn data_to_attrs(data: &EndpointData) -> Vec<String> {
    let mut attrs = Vec::new();
    for addr in data.addrs() {
        match addr {
            TransportAddr::Relay(url) => attrs.push(format!("relay={url}")),
            TransportAddr::Ip(addr) => attrs.push(format!("addr={addr}")),
            TransportAddr::Custom(addr) => attrs.push(format!("addr={addr}")),
            _ => {}
        }
    }
    if let Some(user_data) = data.user_data() {
        attrs.push(format!("user-data={user_data}"));
    }
    attrs
}

fn put_len(bytes: &mut Vec<u8>, len: usize) -> Result<(), SignStatementError> {
    let len = u16::try_from(len).map_err(|_| SignStatementError::TooLarge)?;
    bytes.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], StatementError> {
        let end = self
            .at
            .checked_add(len)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(StatementError::Malformed("truncated"))?;
        let slice = &self.bytes[self.at..end];
        self.at = end;
        Ok(slice)
    }

    fn u16(&mut self) -> Result<u16, StatementError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("2 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, StatementError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }
}

/// Why [`select`] found no usable statement.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectError {
    /// None of the candidates verified for the endpoint at the reader's time. Each
    /// candidate's error is kept, in order.
    NoValidStatement(Vec<StatementError>),
    /// The newest valid candidates disagree: two different statements, both validly
    /// signed by the endpoint's key, with the same `issued_at`. The key holder signed
    /// both; a reader cannot tell which is meant, so it takes neither.
    Conflict {
        /// The shared `issued_at`.
        issued_at: u64,
        /// The conflicting statements.
        statements: Vec<AddressStatement>,
    },
    /// The newest valid candidate is older than the reader's high-water mark: the
    /// reader has already seen a newer statement for this endpoint.
    Stale {
        /// `issued_at` of the newest valid candidate.
        newest: u64,
        /// The reader's high-water mark.
        high_water: u64,
    },
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoValidStatement(errors) => {
                write!(
                    f,
                    "no valid address statement among {} candidates",
                    errors.len()
                )
            }
            Self::Conflict {
                issued_at,
                statements,
            } => write!(
                f,
                "{} different address statements are signed for issued_at {issued_at}",
                statements.len()
            ),
            Self::Stale { newest, high_water } => write!(
                f,
                "newest address statement ({newest}) is older than one already seen ({high_water})"
            ),
        }
    }
}

impl std::error::Error for SelectError {}

/// Chooses the statement to use for `expected` among `candidates`, at `now`.
///
/// Each candidate is checked with [`AddressStatement::verify`]; invalid ones are
/// dropped. Of the rest, the one with the greatest `issued_at` is chosen. Different
/// statements sharing that `issued_at` are a [`SelectError::Conflict`], never a silent
/// pick. `high_water` is the greatest `issued_at` this reader has already accepted for
/// `expected`, if it has one: a newest candidate below it is [`SelectError::Stale`]. A
/// cold reader passes `None` and has no such protection: it cannot tell that a valid,
/// unexpired statement was superseded if the newer one is withheld from it.
pub fn select(
    candidates: impl IntoIterator<Item = impl AsRef<[u8]>>,
    expected: EndpointId,
    now: u64,
    high_water: Option<u64>,
) -> Result<AddressStatement, SelectError> {
    let mut errors = Vec::new();
    let mut newest: Vec<AddressStatement> = Vec::new();
    for candidate in candidates {
        match AddressStatement::verify(candidate.as_ref(), expected, now) {
            Err(err) => errors.push(err),
            Ok(statement) => match newest.first().map(|n| n.issued_at) {
                Some(at) if at > statement.issued_at => {}
                Some(at) if at == statement.issued_at => {
                    if !newest.iter().any(|n| n.bytes == statement.bytes) {
                        newest.push(statement);
                    }
                }
                _ => newest = vec![statement],
            },
        }
    }
    let Some(first) = newest.first() else {
        return Err(SelectError::NoValidStatement(errors));
    };
    if let Some(high_water) = high_water {
        if first.issued_at < high_water {
            return Err(SelectError::Stale {
                newest: first.issued_at,
                high_water,
            });
        }
    }
    if newest.len() > 1 {
        return Err(SelectError::Conflict {
            issued_at: first.issued_at,
            statements: newest,
        });
    }
    Ok(newest.pop().expect("one statement"))
}

/// What [`AddressDirectory::put`] did with a statement it accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    /// It is now the statement held for its endpoint.
    Stored,
    /// The same bytes were already held.
    Unchanged,
    /// A different statement with the same `issued_at` is held as well. Both are kept
    /// and both are served, so readers see the conflict ([`SelectError::Conflict`]).
    Conflicting,
}

/// Why [`AddressDirectory::put`] refused a statement.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PutError {
    /// The statement did not verify for the endpoint it was put under, or is not valid
    /// at the directory's time.
    Statement(StatementError),
    /// The directory has accepted a statement for this endpoint issued after this one.
    NotNewer {
        /// The greatest `issued_at` the directory has accepted for the endpoint.
        held: u64,
        /// `issued_at` of the statement offered.
        offered: u64,
    },
}

impl fmt::Display for PutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Statement(err) => err.fmt(f),
            Self::NotNewer { held, offered } => write!(
                f,
                "a statement issued at {held} is held; {offered} is older"
            ),
        }
    }
}

impl std::error::Error for PutError {}

/// A store-and-serve directory of address statements, keyed by endpoint id.
///
/// It keeps, per endpoint, the verified statements with the greatest `issued_at`:
/// normally one, more than one only when the key holder signed different statements
/// with the same `issued_at`. It never signs or changes a statement and has no key of
/// its own; a reader checks what it serves for itself ([`select`]). The order comes from
/// the signed `issued_at`, not from arrival or the directory's clock, so the directory
/// cannot make an old statement newer. It can withhold, and it can serve an older
/// statement that has not expired. It does not persist anything itself; a service that
/// keeps the statements it accepted can hand them back with [`restore`](Self::restore).
///
/// Expiry removes a statement from what is served, not from what has been seen: the
/// directory remembers the greatest `issued_at` it has accepted per endpoint (one `u64`
/// each, kept for the directory's lifetime) and refuses anything older, so a replay of
/// an older, longer-lived statement is refused after the newer one expires. This
/// binds only an honest directory, and across a restart only if its statements were
/// restored.
#[derive(Debug, Default, Clone)]
pub struct AddressDirectory {
    held: BTreeMap<EndpointId, Vec<AddressStatement>>,
    high_water: BTreeMap<EndpointId, u64>,
}

impl AddressDirectory {
    /// An empty directory.
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers `bytes` as a statement for `endpoint_id`, at the directory's time `now`
    /// (microseconds since the Unix epoch).
    ///
    /// Refused unless it verifies for `endpoint_id` at `now` and was not issued before
    /// the newest statement this directory has accepted for `endpoint_id`, expired or
    /// not.
    pub fn put(
        &mut self,
        endpoint_id: EndpointId,
        bytes: &[u8],
        now: u64,
    ) -> Result<PutOutcome, PutError> {
        let statement =
            AddressStatement::verify(bytes, endpoint_id, now).map_err(PutError::Statement)?;
        self.accept(statement, now)
    }

    /// Takes back a statement this directory accepted before, from its own record of
    /// them (a restart).
    ///
    /// Unlike [`put`](Self::put), an expired statement is not refused: it is not served,
    /// but its `issued_at` raises the endpoint's high-water mark, so an older statement
    /// that has not expired is still refused after the restart. The signature is checked
    /// as always, so the record can only carry marks the key holders signed.
    pub fn restore(&mut self, bytes: &[u8], now: u64) -> Result<PutOutcome, PutError> {
        let statement = AddressStatement::verify_signed(bytes).map_err(PutError::Statement)?;
        self.accept(statement, now)
    }

    /// Whether the directory has accepted a statement for `endpoint_id`, expired or not.
    pub fn knows(&self, endpoint_id: EndpointId) -> bool {
        self.high_water.contains_key(&endpoint_id)
    }

    /// How many endpoints the directory has accepted a statement for, expired or not.
    pub fn endpoints(&self) -> usize {
        self.high_water.len()
    }

    /// What [`accept`](Self::accept) would do with `statement` at `now`, without
    /// changing anything.
    ///
    /// A service that keeps a durable record of what it accepted can ask first, write
    /// the record, and only then accept, so what it serves never runs ahead of what
    /// it would restore.
    pub fn preview(&self, statement: &AddressStatement, now: u64) -> Result<PutOutcome, PutError> {
        if let Some(&mark) = self.high_water.get(&statement.endpoint_id)
            && mark > statement.issued_at
        {
            return Err(PutError::NotNewer {
                held: mark,
                offered: statement.issued_at,
            });
        }
        if now >= statement.expires_at {
            // Only `restore` gets here: the mark is raised, nothing more is served.
            return Ok(PutOutcome::Stored);
        }
        // Everything held that is still live and not older than `statement` was issued
        // at the same time: nothing held is newer than the mark.
        let mut same = self
            .held
            .get(&statement.endpoint_id)
            .into_iter()
            .flatten()
            .filter(|h| now < h.expires_at && h.issued_at >= statement.issued_at)
            .peekable();
        if same.peek().is_none() {
            Ok(PutOutcome::Stored)
        } else if same.any(|h| h.bytes == statement.bytes) {
            Ok(PutOutcome::Unchanged)
        } else {
            Ok(PutOutcome::Conflicting)
        }
    }

    /// Accepts a statement that has already been verified, as [`put`](Self::put) and
    /// [`restore`](Self::restore) do once they have checked it. Expired statements
    /// only raise the mark, as with `restore`.
    pub fn accept(
        &mut self,
        statement: AddressStatement,
        now: u64,
    ) -> Result<PutOutcome, PutError> {
        let outcome = self.preview(&statement, now)?;
        let endpoint_id = statement.endpoint_id;
        self.high_water.insert(endpoint_id, statement.issued_at);
        let held = self.held.entry(endpoint_id).or_default();
        held.retain(|h| now < h.expires_at && h.issued_at >= statement.issued_at);
        if now < statement.expires_at && outcome != PutOutcome::Unchanged {
            held.push(statement);
        }
        if held.is_empty() {
            self.held.remove(&endpoint_id);
        }
        Ok(outcome)
    }

    /// Forgets everything about `endpoint_id`: what is held and its high-water mark.
    ///
    /// Only safe once no statement the endpoint signed before can still be valid, for
    /// example a retention period after the newest one expired.
    pub fn forget(&mut self, endpoint_id: EndpointId) {
        self.held.remove(&endpoint_id);
        self.high_water.remove(&endpoint_id);
    }

    /// The statements held for `endpoint_id` that have not expired at `now`.
    ///
    /// Expired statements are dropped as they are found.
    pub fn get(&mut self, endpoint_id: EndpointId, now: u64) -> &[AddressStatement] {
        if let Some(held) = self.held.get_mut(&endpoint_id) {
            held.retain(|h| now < h.expires_at);
            if held.is_empty() {
                self.held.remove(&endpoint_id);
            }
        }
        self.held
            .get(&endpoint_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// Encodes statements for one response: each as a 4-byte big-endian length, then its
/// bytes. This framing is the directory's, not part of a statement.
pub fn encode_response<'a>(statements: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for statement in statements {
        out.extend_from_slice(&(statement.len() as u32).to_be_bytes());
        out.extend_from_slice(statement);
    }
    out
}

/// Splits a response made by [`encode_response`] into its statements' bytes.
///
/// `None` if the framing does not add up. The statements themselves are not checked.
pub fn decode_response(mut body: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (len, rest) = body.split_at_checked(4)?;
        let len = u32::from_be_bytes(len.try_into().ok()?) as usize;
        if len > MAX_STATEMENT_BYTES {
            return None;
        }
        let (statement, rest) = rest.split_at_checked(len)?;
        out.push(statement);
        body = rest;
    }
    Some(out)
}

#[cfg(test)]
mod tests;

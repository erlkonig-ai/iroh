use iroh_base::{EndpointId, KeyParsingError};

/// Formerly a cache of parsed Ed25519 public keys.
///
/// In this fork an endpoint id in a relay frame is an opaque 32-byte key handle, which needs no
/// parsing, so there is nothing to cache. The type stays because the server and client APIs
/// carry it; it only checks the length.
#[derive(Debug, Clone)]
pub struct KeyCache(());

impl KeyCache {
    /// Key cache to be used in tests.
    #[cfg(all(test, feature = "server"))]
    pub fn test() -> Self {
        Self(())
    }

    /// Create a new key cache. The capacity is ignored: ids need no parsing.
    pub fn new(_capacity: usize) -> Self {
        Self(())
    }

    /// Reads an endpoint id (a key handle) from a slice of exactly 32 bytes.
    pub fn key_from_slice(&self, slice: &[u8]) -> Result<EndpointId, KeyParsingError> {
        let bytes: [u8; EndpointId::LENGTH] = slice
            .try_into()
            .map_err(|_| n0_error::e!(KeyParsingError::InvalidLength))?;
        Ok(EndpointId::from_raw(bytes))
    }
}

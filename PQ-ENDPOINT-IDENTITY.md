# Post-quantum endpoint identity (work in progress)

This is a fork of [n0-computer/iroh](https://github.com/n0-computer/iroh) at
v1.0.3, maintained by Erlkönig for TribleSpace. It is an experiment, not a
release. No crate is published from it, and nothing here is deployed.

## What changes

- **Endpoint ids are key handles.** An `EndpointId` is an opaque 32-byte id:
  the BLAKE3 handle of a typed public key (scheme id followed by the
  canonical key), the same handle TribleSpace uses for signing keys. TLS
  checks that the presented key's handle equals the dialed id. The bytes of
  an id are never read as a key.
- **ML-DSA-44 identities** work in TLS alongside Ed25519.
- **Relay**: clients register under their key handle with a signature in
  their own scheme. Stock and forked relays refuse each other at the upgrade.
- **mDNS**: a vendored `iroh-mdns-address-lookup` 0.4.0, patched to carry key
  handles.
- **Address lookup by handle** (features `address-statement` in `iroh-dns`,
  `handle-directory` in `iroh`, both off by default): a portable address
  statement signed by the endpoint's own key, served by a directory keyed by
  handle. A reader verifies the key against the handle and the signature, and
  rejects foreign signers, tampering and expired data. A directory can
  withhold statements or serve an older unexpired one; it cannot forge them.

## Status

- Not interoperable with stock iroh endpoints, relays or pkarr, by design.
  pkarr publishing is refused, because pkarr names endpoints by a raw Ed25519
  key.
- Tested on loopback and with in-process test servers only. No live relay or
  directory service exists yet.
- Integration with TribleSpace's sync layer is in progress elsewhere.

Branches: `pq/endpoint-identity-slice1` (identity and TLS),
`pq/endpoint-identity-slice2` (relay and mDNS), and `pq/endpoint-identity`
(address lookup; contains the other two).

Licensed like upstream iroh, under MIT or Apache-2.0 (see `LICENSE-MIT` and
`LICENSE-APACHE`).

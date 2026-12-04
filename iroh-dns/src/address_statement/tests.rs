//! Address statements: signing, checking, the directory and the reader's choice.
//!
//! Every refusal below is shown against a statement that is accepted when nothing has
//! been changed, so a refusal cannot pass because the fixture was broken.

use iroh_base::{EndpointId, Identity, IdentityScheme, MlDsa44SecretKey, SecretKey, TransportAddr};

use super::*;

/// 2026-12-04T15:00:00Z, in microseconds since the Unix epoch.
const T0: u64 = 1_796_396_400_000_000;
const MINUTE: u64 = 60 * 1_000_000;

fn ml_dsa(seed: u8) -> Identity {
    MlDsa44SecretKey::from_seed(&[seed; 32])
        .expect("ML-DSA-44 key from seed")
        .into()
}

fn ed25519(seed: u8) -> Identity {
    SecretKey::from_bytes(&[seed; 32]).into()
}

fn data(port: u16) -> EndpointData {
    EndpointData::from_iter([
        TransportAddr::Relay("https://relay.example.test./".parse().expect("relay url")),
        TransportAddr::Ip(format!("192.0.2.7:{port}").parse().expect("socket addr")),
    ])
}

fn statement(identity: &Identity, port: u16, issued_at: u64) -> AddressStatement {
    AddressStatement::sign(identity, &data(port), issued_at, issued_at + 15 * MINUTE).expect("sign")
}

/// The layout written out again by hand, independently of `sign`, so the tests can
/// make statements `sign` refuses to make (a lifetime over the cap) and so the layout
/// in the module documentation is checked against the code.
fn sign_raw(identity: &Identity, issued_at: u64, expires_at: u64, attrs: &[&str]) -> Vec<u8> {
    let mut bytes = ADDRESS_STATEMENT_KIND.to_vec();
    bytes.extend_from_slice(&issued_at.to_be_bytes());
    bytes.extend_from_slice(&expires_at.to_be_bytes());
    let key = identity.public_key_blob();
    bytes.extend_from_slice(&(key.len() as u16).to_be_bytes());
    bytes.extend_from_slice(&key);
    bytes.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for attr in attrs {
        bytes.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        bytes.extend_from_slice(attr.as_bytes());
    }
    let signature = identity.sign(&bytes).expect("sign");
    bytes.extend_from_slice(&signature);
    bytes
}

#[test]
fn kind_is_the_minted_id() {
    let hex: String = ADDRESS_STATEMENT_KIND
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    assert_eq!(hex, "5237D5773386B7B7D9529632F95C0D9C");
}

#[test]
fn ml_dsa_statement_verifies_for_its_handle() {
    let identity = ml_dsa(7);
    let signed = statement(&identity, 1000, T0);
    let id = identity.endpoint_id();
    assert_eq!(
        id,
        EndpointId::from_raw(IdentityScheme::MlDsa44.key_handle(&identity.public_key_bytes()))
    );
    let read = AddressStatement::verify(signed.as_bytes(), id, T0 + MINUTE).expect("verify");
    assert_eq!(read, signed);
    assert_eq!(read.scheme(), IdentityScheme::MlDsa44);
    let info = read.endpoint_info();
    assert_eq!(info.endpoint_id, id);
    assert_eq!(
        info.ip_addrs().collect::<Vec<_>>(),
        vec![&"192.0.2.7:1000".parse().unwrap()]
    );
    assert_eq!(info.relay_urls().count(), 1);
    // 16 + 8 + 8 + 2 + (16 + 1312) + 2 + attrs + 2420.
    let attrs: usize = read.attrs().iter().map(|a| 2 + a.len()).sum();
    assert_eq!(signed.as_bytes().len(), 3784 + attrs);
}

#[test]
fn hand_written_layout_is_the_signed_layout() {
    let identity = ml_dsa(7);
    let attrs = ["relay=https://relay.example.test./", "addr=192.0.2.7:1000"];
    let raw = sign_raw(&identity, T0, T0 + 15 * MINUTE, &attrs);
    let read = AddressStatement::verify(&raw, identity.endpoint_id(), T0).expect("verify");
    assert_eq!(read.attrs(), &attrs.map(String::from));
    // ML-DSA-44 signing is hedged, so the bytes differ from `sign`'s but everything
    // before the signature is the same.
    let signed = statement(&identity, 1000, T0);
    assert_eq!(raw.len(), signed.as_bytes().len());
    assert_eq!(
        raw[..raw.len() - 2420],
        signed.as_bytes()[..raw.len() - 2420]
    );
}

#[test]
fn ed25519_statement_verifies_for_its_handle_not_its_raw_key() {
    let identity = ed25519(9);
    let signed = statement(&identity, 1000, T0);
    let id = identity.endpoint_id();
    AddressStatement::verify(signed.as_bytes(), id, T0).expect("verify under the handle");
    let raw_key = EndpointId::from_raw(identity.public_key_bytes().try_into().unwrap());
    assert_ne!(raw_key, id);
    assert_eq!(
        AddressStatement::verify(signed.as_bytes(), raw_key, T0),
        Err(StatementError::WrongEndpoint {
            expected: raw_key,
            found: id
        })
    );
}

#[test]
fn foreign_signer_is_refused() {
    let wanted = ml_dsa(7);
    let other = ml_dsa(8);
    let foreign = statement(&other, 1000, T0);
    assert_eq!(
        AddressStatement::verify(foreign.as_bytes(), wanted.endpoint_id(), T0),
        Err(StatementError::WrongEndpoint {
            expected: wanted.endpoint_id(),
            found: other.endpoint_id()
        })
    );
    // An Ed25519 key cannot answer for an ML-DSA-44 handle either.
    let ed = statement(&ed25519(9), 1000, T0);
    assert!(matches!(
        AddressStatement::verify(ed.as_bytes(), wanted.endpoint_id(), T0),
        Err(StatementError::WrongEndpoint { .. })
    ));
}

#[test]
fn wanted_key_with_a_foreign_signature_is_refused() {
    // The other key signs a statement, then the wanted key's blob is put in its place:
    // the handle now matches, the signature does not.
    let wanted = ml_dsa(7);
    let other = ml_dsa(8);
    let mut bytes = statement(&other, 1000, T0).as_bytes().to_vec();
    let key_at = 16 + 8 + 8 + 2;
    let blob = wanted.public_key_blob();
    bytes[key_at..key_at + blob.len()].copy_from_slice(&blob);
    assert_eq!(
        AddressStatement::verify(&bytes, wanted.endpoint_id(), T0),
        Err(StatementError::BadSignature)
    );
}

#[test]
fn tampering_is_refused() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let signed = statement(&identity, 1000, T0);
    AddressStatement::verify(signed.as_bytes(), id, T0).expect("untouched verifies");

    // The port in `addr=192.0.2.7:1000` becomes 1001.
    let mut bytes = signed.as_bytes().to_vec();
    let at = bytes
        .windows(4)
        .position(|w| w == b"1000")
        .expect("port in attrs");
    bytes[at + 3] = b'1';
    assert_eq!(
        AddressStatement::verify(&bytes, id, T0),
        Err(StatementError::BadSignature)
    );

    // A later expiry.
    let mut bytes = signed.as_bytes().to_vec();
    bytes[24..32].copy_from_slice(&(T0 + 30 * MINUTE).to_be_bytes());
    assert_eq!(
        AddressStatement::verify(&bytes, id, T0),
        Err(StatementError::BadSignature)
    );

    // A later issued_at, which would make it look newer.
    let mut bytes = signed.as_bytes().to_vec();
    bytes[16..24].copy_from_slice(&(T0 + MINUTE).to_be_bytes());
    assert_eq!(
        AddressStatement::verify(&bytes, id, T0),
        Err(StatementError::BadSignature)
    );

    // One flipped signature bit.
    let mut bytes = signed.as_bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    assert_eq!(
        AddressStatement::verify(&bytes, id, T0),
        Err(StatementError::BadSignature)
    );
}

#[test]
fn time_bounds() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let signed = statement(&identity, 1000, T0);
    let expires = T0 + 15 * MINUTE;
    AddressStatement::verify(signed.as_bytes(), id, expires - 1).expect("last instant");
    assert_eq!(
        AddressStatement::verify(signed.as_bytes(), id, expires),
        Err(StatementError::Expired)
    );
    AddressStatement::verify(signed.as_bytes(), id, T0 - MAX_CLOCK_SKEW).expect("skew edge");
    assert_eq!(
        AddressStatement::verify(signed.as_bytes(), id, T0 - MAX_CLOCK_SKEW - 1),
        Err(StatementError::NotYetValid)
    );
}

#[test]
fn lifetime_is_capped() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    assert_eq!(
        AddressStatement::sign(&identity, &data(1000), T0, T0 + MAX_STATEMENT_LIFETIME + 1),
        Err(SignStatementError::BadLifetime)
    );
    assert_eq!(
        AddressStatement::sign(&identity, &data(1000), T0, T0),
        Err(SignStatementError::BadLifetime)
    );
    let at_cap = sign_raw(&identity, T0, T0 + MAX_STATEMENT_LIFETIME, &[]);
    AddressStatement::verify(&at_cap, id, T0).expect("at the cap");
    // Signed correctly by the right key, and still refused: a long-lived statement
    // would widen the window in which a stale one can be replayed.
    let over = sign_raw(&identity, T0, T0 + MAX_STATEMENT_LIFETIME + 1, &[]);
    assert_eq!(
        AddressStatement::verify(&over, id, T0),
        Err(StatementError::BadLifetime)
    );
    let backwards = sign_raw(&identity, T0, T0 - 1, &[]);
    assert_eq!(
        AddressStatement::verify(&backwards, id, T0),
        Err(StatementError::BadLifetime)
    );
}

#[test]
fn malformed_bytes_are_refused() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let good = sign_raw(&identity, T0, T0 + MINUTE, &["addr=192.0.2.7:1"]);
    AddressStatement::verify(&good, id, T0).expect("control verifies");

    let mut wrong_kind = good.clone();
    wrong_kind[0] ^= 1;
    assert!(matches!(
        AddressStatement::verify(&wrong_kind, id, T0),
        Err(StatementError::Malformed(_))
    ));
    assert!(matches!(
        AddressStatement::verify(&good[..good.len() - 1], id, T0),
        Err(StatementError::Malformed(_))
    ));
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(matches!(
        AddressStatement::verify(&trailing, id, T0),
        Err(StatementError::Malformed(_))
    ));
    assert!(matches!(
        AddressStatement::verify(&good[..20], id, T0),
        Err(StatementError::Malformed(_))
    ));
    let mut unknown_scheme = good.clone();
    unknown_scheme[16 + 8 + 8 + 2] ^= 1;
    assert_eq!(
        AddressStatement::verify(&unknown_scheme, id, T0),
        Err(StatementError::UnsupportedKey)
    );
    let huge = vec![0u8; MAX_STATEMENT_BYTES + 1];
    assert!(matches!(
        AddressStatement::verify(&huge, id, T0),
        Err(StatementError::Malformed(_))
    ));
}

#[test]
fn unknown_attributes_are_skipped() {
    let identity = ml_dsa(7);
    let raw = sign_raw(
        &identity,
        T0,
        T0 + MINUTE,
        &[
            "future=whatever",
            "addr=192.0.2.7:4",
            "addr=not an address",
            "noequals",
        ],
    );
    let read = AddressStatement::verify(&raw, identity.endpoint_id(), T0).expect("verify");
    let info = read.endpoint_info();
    assert_eq!(
        info.ip_addrs().collect::<Vec<_>>(),
        vec![&"192.0.2.7:4".parse().unwrap()]
    );
    assert_eq!(info.relay_urls().count(), 0);
}

#[test]
fn directory_keeps_the_newest_by_signed_time_not_by_arrival() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let old = statement(&identity, 1000, T0);
    let new = statement(&identity, 2000, T0 + MINUTE);

    // Newer first, then the older one: arrival order does not decide.
    let mut directory = AddressDirectory::new();
    assert_eq!(
        directory.put(id, new.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(
        directory.put(id, old.as_bytes(), T0 + MINUTE),
        Err(PutError::NotNewer {
            held: T0 + MINUTE,
            offered: T0
        })
    );
    assert_eq!(directory.get(id, T0 + MINUTE), std::slice::from_ref(&new));

    // Older first, then the newer one replaces it.
    let mut directory = AddressDirectory::new();
    assert_eq!(
        directory.put(id, old.as_bytes(), T0),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(
        directory.put(id, old.as_bytes(), T0),
        Ok(PutOutcome::Unchanged)
    );
    assert_eq!(
        directory.put(id, new.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(directory.get(id, T0 + MINUTE), std::slice::from_ref(&new));
}

#[test]
fn an_address_change_at_one_handle_is_followed() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let mut directory = AddressDirectory::new();
    directory
        .put(id, statement(&identity, 1000, T0).as_bytes(), T0)
        .expect("first");
    let first = select(
        directory.get(id, T0).iter().map(|s| s.as_bytes()),
        id,
        T0,
        None,
    )
    .expect("first lookup");
    assert_eq!(
        first.endpoint_info().ip_addrs().next(),
        Some(&"192.0.2.7:1000".parse().unwrap())
    );

    // The endpoint moves and says so; a fresh lookup at the same handle finds the move.
    directory
        .put(
            id,
            statement(&identity, 2000, T0 + MINUTE).as_bytes(),
            T0 + MINUTE,
        )
        .expect("moved");
    let moved = select(
        directory.get(id, T0 + MINUTE).iter().map(|s| s.as_bytes()),
        id,
        T0 + MINUTE,
        Some(first.issued_at()),
    )
    .expect("fresh lookup");
    assert_eq!(moved.endpoint_id(), id);
    assert_eq!(
        moved.endpoint_info().ip_addrs().next(),
        Some(&"192.0.2.7:2000".parse().unwrap())
    );
}

#[test]
fn directory_refuses_what_a_reader_would_refuse() {
    let wanted = ml_dsa(7);
    let other = ml_dsa(8);
    let id = wanted.endpoint_id();
    let mut directory = AddressDirectory::new();
    assert!(matches!(
        directory.put(id, statement(&other, 1000, T0).as_bytes(), T0),
        Err(PutError::Statement(StatementError::WrongEndpoint { .. }))
    ));
    let mut tampered = statement(&wanted, 1000, T0).as_bytes().to_vec();
    tampered[20] ^= 1;
    assert_eq!(
        directory.put(id, &tampered, T0),
        Err(PutError::Statement(StatementError::BadSignature))
    );
    assert_eq!(
        directory.put(
            id,
            statement(&wanted, 1000, T0).as_bytes(),
            T0 + 15 * MINUTE
        ),
        Err(PutError::Statement(StatementError::Expired))
    );
    assert!(directory.get(id, T0).is_empty());
}

#[test]
fn directory_drops_expired_statements() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let mut directory = AddressDirectory::new();
    directory
        .put(id, statement(&identity, 1000, T0).as_bytes(), T0)
        .expect("put");
    assert_eq!(directory.get(id, T0 + 15 * MINUTE - 1).len(), 1);
    assert!(directory.get(id, T0 + 15 * MINUTE).is_empty());
}

/// Expiry drops a statement from what the directory serves, not from what it has seen:
/// once it held a statement issued at t, it refuses any statement issued before t, even
/// one that is still valid on its own after the newer one expired.
#[test]
fn directory_keeps_its_high_water_after_the_newest_expires() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let older = AddressStatement::sign(&identity, &data(1000), T0, T0 + 60 * MINUTE).expect("sign");
    let newer =
        AddressStatement::sign(&identity, &data(2000), T0 + MINUTE, T0 + 5 * MINUTE).expect("sign");
    let mut directory = AddressDirectory::new();
    assert_eq!(
        directory.put(id, older.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(
        directory.put(id, newer.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );

    let later = T0 + 10 * MINUTE;
    assert!(directory.get(id, later).is_empty(), "the newer one expired");
    assert_eq!(
        directory.put(id, older.as_bytes(), later),
        Err(PutError::NotNewer {
            held: T0 + MINUTE,
            offered: T0
        })
    );
    assert!(directory.get(id, later).is_empty());
}

#[test]
fn same_version_conflicts_are_kept_and_surfaced() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let a = statement(&identity, 1000, T0);
    let b = statement(&identity, 3000, T0);
    assert_ne!(a.as_bytes(), b.as_bytes());

    let mut directory = AddressDirectory::new();
    assert_eq!(directory.put(id, a.as_bytes(), T0), Ok(PutOutcome::Stored));
    assert_eq!(
        directory.put(id, b.as_bytes(), T0),
        Ok(PutOutcome::Conflicting)
    );
    assert_eq!(
        directory.put(id, b.as_bytes(), T0),
        Ok(PutOutcome::Unchanged)
    );
    let served: Vec<&[u8]> = directory.get(id, T0).iter().map(|s| s.as_bytes()).collect();
    assert_eq!(served, vec![a.as_bytes(), b.as_bytes()]);

    // A reader takes neither.
    match select(served.iter().copied(), id, T0, None) {
        Err(SelectError::Conflict {
            issued_at,
            statements,
        }) => {
            assert_eq!(issued_at, T0);
            assert_eq!(statements, vec![a.clone(), b.clone()]);
        }
        other => panic!("expected a conflict, got {other:?}"),
    }
    // Also when only the reader sees both, from two directories.
    assert!(matches!(
        select([b.as_bytes(), a.as_bytes()], id, T0, None),
        Err(SelectError::Conflict { .. })
    ));
    // A newer statement settles it.
    let c = statement(&identity, 4000, T0 + MINUTE);
    assert_eq!(
        directory.put(id, c.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(directory.get(id, T0 + MINUTE), std::slice::from_ref(&c));
}

#[test]
fn freshness_for_a_returning_reader_and_for_a_cold_one() {
    let identity = ml_dsa(7);
    let id = identity.endpoint_id();
    let old = statement(&identity, 1000, T0);
    let new = statement(&identity, 2000, T0 + MINUTE);
    let now = T0 + 2 * MINUTE;

    // A directory that withholds the successor and keeps serving the older statement,
    // which has not expired.
    let withheld = [old.as_bytes()];

    // A returning reader accepted `new` before. It refuses the older one.
    assert_eq!(
        select(withheld, id, now, Some(new.issued_at())),
        Err(SelectError::Stale {
            newest: T0,
            high_water: T0 + MINUTE
        })
    );
    // At its own high-water mark the same statement is still fine.
    assert_eq!(
        select([new.as_bytes()], id, now, Some(new.issued_at())),
        Ok(new.clone())
    );

    // A cold reader has nothing to compare with: the older statement is valid and
    // unexpired, so it is accepted. This is the gap; only expiry closes it.
    assert_eq!(select(withheld, id, now, None), Ok(old.clone()));
    // ...until the older statement expires.
    assert!(matches!(
        select(withheld, id, T0 + 15 * MINUTE, None),
        Err(SelectError::NoValidStatement(errors)) if errors == vec![StatementError::Expired]
    ));
    // Served both, a cold reader takes the newer.
    assert_eq!(
        select([old.as_bytes(), new.as_bytes()], id, now, None),
        Ok(new)
    );
}

#[test]
fn reader_drops_invalid_candidates_and_keeps_their_errors() {
    let wanted = ml_dsa(7);
    let id = wanted.endpoint_id();
    let good = statement(&wanted, 1000, T0);
    let foreign = statement(&ml_dsa(8), 1000, T0 + MINUTE);
    assert_eq!(
        select([foreign.as_bytes(), good.as_bytes()], id, T0 + MINUTE, None),
        Ok(good)
    );
    assert!(matches!(
        select([foreign.as_bytes()], id, T0 + MINUTE, None),
        Err(SelectError::NoValidStatement(errors))
            if matches!(errors.as_slice(), [StatementError::WrongEndpoint { .. }])
    ));
}

#[test]
fn response_framing_round_trips() {
    let a = statement(&ml_dsa(7), 1000, T0);
    let b = statement(&ed25519(9), 1000, T0);
    let body = encode_response([a.as_bytes(), b.as_bytes()]);
    assert_eq!(
        decode_response(&body),
        Some(vec![a.as_bytes(), b.as_bytes()])
    );
    assert_eq!(decode_response(&[]), Some(vec![]));
    assert_eq!(decode_response(&body[..body.len() - 1]), None);
    assert_eq!(decode_response(&[0, 0, 0xff, 0xff]), None);
}

#[test]
fn restore_keeps_the_mark_of_an_expired_statement() {
    let identity = ml_dsa(31);
    let id = identity.endpoint_id();
    let older = AddressStatement::sign(&identity, &data(1000), T0, T0 + 60 * MINUTE).expect("sign");
    let newer =
        AddressStatement::sign(&identity, &data(2000), T0 + MINUTE, T0 + 5 * MINUTE).expect("sign");
    let later = T0 + 10 * MINUTE;

    // A fresh directory, without the record, would take the older one.
    let mut fresh = AddressDirectory::new();
    assert_eq!(
        fresh.put(id, older.as_bytes(), later),
        Ok(PutOutcome::Stored)
    );

    let mut restored = AddressDirectory::new();
    assert_eq!(
        restored.restore(newer.as_bytes(), later),
        Ok(PutOutcome::Stored)
    );
    assert!(restored.knows(id));
    assert_eq!(restored.endpoints(), 1);
    assert!(restored.get(id, later).is_empty(), "expired, so not served");
    assert_eq!(
        restored.put(id, older.as_bytes(), later),
        Err(PutError::NotNewer {
            held: T0 + MINUTE,
            offered: T0
        })
    );

    // A live statement restores as served.
    let mut live = AddressDirectory::new();
    assert_eq!(
        live.restore(older.as_bytes(), T0 + MINUTE),
        Ok(PutOutcome::Stored)
    );
    assert_eq!(live.get(id, T0 + MINUTE), &[older.clone()]);

    // A tampered record is refused like any statement.
    let mut tampered = newer.as_bytes().to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        AddressDirectory::new().restore(&tampered, later),
        Err(PutError::Statement(_))
    ));
}

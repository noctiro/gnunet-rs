//! Exact purpose region and multi-hop signature authority tests.
use gnunet_dht::path::{self, Failure, ReceiveContext, RecordedPath, TrackedPath};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hash::hash512;
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::dht::Path;
fn entry(
    key: &EddsaPrivateKey,
    pred: &[u8; 32],
    succ: &[u8; 32],
    payload: &[u8],
    exp: u64,
) -> Result<[u8; 96], Error> {
    let sig = key.sign(6, &path::region(&hash512(payload), exp, pred, succ))?;
    let mut out = [0; 96];
    out[..64].copy_from_slice(sig.as_bytes());
    out[64..].copy_from_slice(key.public_key().as_bytes());
    Ok(out)
}
#[test]
fn region_is_exact_purpose_expiration_hash_predecessor_successor() {
    let b = path::region(&[5; 64], 0x0102030405060708, &[7; 32], &[9; 32]);
    assert_eq!(
        &b[..16],
        &[0, 0, 0, 144, 0, 0, 0, 6, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(&b[16..80], &[5; 64]);
    assert_eq!(&b[80..112], &[7; 32]);
    assert_eq!(&b[112..], &[9; 32]);
}
#[test]
fn put_get_chain_binds_actual_signers_all_links_payload_and_recipient() -> Result<(), Error> {
    let a = EddsaPrivateKey::from_seed([1; 32]);
    let b = EddsaPrivateKey::from_seed([2; 32]);
    let c = EddsaPrivateKey::from_seed([3; 32]);
    let a_id = *a.public_key().as_bytes();
    let b_id = *b.public_key().as_bytes();
    let c_id = *c.public_key().as_bytes();
    let payload = b"real original block";
    let exp = 0x0102030405060708;
    let pp = entry(&a, &[0; 32], &b_id, payload, exp)?;
    let gp = entry(&b, &a_id, &c_id, payload, exp)?;
    path::verify(payload, exp, None, Path::new(&pp)?, Path::new(&gp)?, &c_id)
        .map_err(|_| Error::Authentication)?;
    assert!(path::verify(b"other", exp, None, Path::new(&pp)?, Path::new(&gp)?, &c_id).is_err());
    assert!(
        path::verify(
            payload,
            exp + 1,
            None,
            Path::new(&pp)?,
            Path::new(&gp)?,
            &c_id
        )
        .is_err()
    );
    assert!(path::verify(payload, exp, None, Path::new(&pp)?, Path::new(&gp)?, &a_id).is_err());
    // Last sender is C, whose separate signature is not already part of either path.
    let recipient = [4; 32];
    let sig = c.sign(6, &path::region(&hash512(payload), exp, &b_id, &recipient))?;
    let tracked = TrackedPath {
        payload,
        expiration: AbsoluteTime::from_micros(exp),
        recorded: RecordedPath {
            truncated: None,
            put: Path::new(&pp)?,
            get: Path::new(&gp)?,
        },
        sender_signature: sig.as_bytes(),
    };
    let context = ReceiveContext {
        sender: &c_id,
        recipient: &recipient,
        now: AbsoluteTime::from_micros(exp),
    };
    path::verify_incoming(&tracked, context)?;
    assert_eq!(
        path::verify_incoming(
            &tracked,
            ReceiveContext {
                now: AbsoluteTime::from_micros(exp + 1),
                ..context
            }
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        path::verify_incoming(
            &tracked,
            ReceiveContext {
                sender: &a_id,
                ..context
            }
        ),
        Err(Error::Authentication)
    );
    Ok(())
}

#[test]
fn incoming_recovery_borrows_the_suffix_and_never_salvages_the_sender() -> Result<(), Error> {
    let a = EddsaPrivateKey::from_seed([1; 32]);
    let b = EddsaPrivateKey::from_seed([2; 32]);
    let c = EddsaPrivateKey::from_seed([3; 32]);
    let aid = a.public_key();
    let bid = b.public_key();
    let cid = c.public_key();
    let payload = b"block";
    let exp = 99;
    let recipient = [4; 32];
    let mut put = entry(&a, &[0; 32], bid.as_bytes(), payload, exp)?;
    put[0] ^= 1;
    let get = entry(&b, aid.as_bytes(), cid.as_bytes(), payload, exp)?;
    let digest = hash512(payload);
    let signature = c.sign(
        path::PURPOSE,
        &path::region(&digest, exp, bid.as_bytes(), &recipient),
    )?;
    let context = ReceiveContext {
        sender: cid.as_bytes(),
        recipient: &recipient,
        now: AbsoluteTime::from_micros(exp),
    };
    let mut proof = TrackedPath {
        payload,
        expiration: AbsoluteTime::from_micros(exp),
        recorded: RecordedPath {
            truncated: None,
            put: Path::new(&put)?,
            get: Path::new(&get)?,
        },
        sender_signature: signature.as_bytes(),
    };
    assert_eq!(
        path::verify_incoming(&proof, context),
        Err(Error::Authentication)
    );
    let recovered = path::receive_incoming(&proof, context)?;
    assert_eq!(recovered.removed, 1);
    assert_eq!(recovered.truncated, Some(*aid.as_bytes()));
    assert!(recovered.put.is_empty());
    assert!(core::ptr::eq(recovered.get.as_bytes(), &get[..]));
    assert_eq!(recovered.payload_hash(), &digest);

    let mut invalid_get = get;
    invalid_get[0] ^= 1;
    proof.recorded.get = Path::new(&invalid_get)?;
    let recovered = path::receive_incoming(&proof, context)?;
    assert_eq!(recovered.removed, 2);
    assert_eq!(recovered.truncated, Some(*bid.as_bytes()));
    assert!(recovered.put.is_empty());
    assert!(recovered.get.is_empty());

    proof.sender_signature = &[0; 64];
    assert_eq!(
        path::receive_incoming(&proof, context),
        Err(Error::Authentication)
    );
    Ok(())
}
#[test]
fn invalid_prefix_requires_explicit_truncation_and_suffix_reverification() -> Result<(), Error> {
    let a = EddsaPrivateKey::from_seed([1; 32]);
    let b = EddsaPrivateKey::from_seed([2; 32]);
    let aid = *a.public_key().as_bytes();
    let bid = *b.public_key().as_bytes();
    let recipient = [3; 32];
    let mut pp = entry(&a, &[0; 32], &bid, b"block", 99)?;
    pp[1] ^= 1;
    let gp = entry(&b, &aid, &recipient, b"block", 99)?;
    let failure = path::verify(
        b"block",
        99,
        None,
        Path::new(&pp)?,
        Path::new(&gp)?,
        &recipient,
    )
    .err()
    .ok_or(Error::InvalidInput)?;
    assert_eq!(
        failure,
        Failure {
            index: 0,
            reason: gnunet_types::Error::Authentication
        }
    );
    let suffix = path::suffix(Path::new(&pp)?, Path::new(&gp)?, failure)?;
    assert!(suffix.put.is_empty());
    assert_eq!(suffix.get.len(), 1);
    assert_eq!(suffix.truncated, aid);
    path::verify(
        b"block",
        99,
        Some(&suffix.truncated),
        suffix.put,
        suffix.get,
        &recipient,
    )
    .map_err(|_| Error::Authentication)?;
    assert!(path::verify(b"block", 99, None, suffix.put, suffix.get, &recipient).is_err());
    assert_eq!(
        path::suffix(
            Path::empty(),
            Path::empty(),
            Failure {
                index: 0,
                reason: gnunet_types::Error::Authentication
            }
        ),
        Err(Error::InvalidInput)
    );
    Ok(())
}

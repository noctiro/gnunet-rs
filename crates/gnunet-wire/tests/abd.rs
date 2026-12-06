//! ABI checks for lending the ABD result body to an in-place encoder.

use gnunet_types::Error;
use gnunet_wire::official::{
    abd::{Chain, Delegate, EDKEY, KEY_BYTES, Key, Response, ResultPrefix, SIGNATURE_BYTES},
    message_type as mt,
};

#[test]
fn result_prefix_lends_only_the_final_body() -> Result<(), Error> {
    let mut issuer_bytes = [1; KEY_BYTES];
    issuer_bytes[..4].copy_from_slice(&EDKEY.to_be_bytes());
    let mut subject_bytes = [2; KEY_BYTES];
    subject_bytes[..4].copy_from_slice(&EDKEY.to_be_bytes());
    let mut signature = [0; SIGNATURE_BYTES];
    signature[..4].copy_from_slice(&EDKEY.to_be_bytes());
    let issuer = Key::new(&issuer_bytes)?;
    let subject = Key::new(&subject_bytes)?;
    let edge = Chain {
        issuer,
        subject,
        issuer_attribute: b"role",
        subject_attribute: Some(b"member"),
    };
    let leaf = Delegate {
        signature: &signature,
        issuer,
        subject,
        expiration_us: 123,
        issuer_attribute: b"role",
        subject_attribute: None,
    };
    let edge_len = edge.encoded_len()?;
    let payload_len = edge_len + leaf.ipc_len(true)?;
    let prefix = ResultPrefix::new(mt::ABD_VERIFY_RESULT, 42, 1, 1, 1, payload_len)?;
    let mut frame = vec![0xaa; prefix.frame_len() + 1];
    let (edges, leaves) = prefix.encode(&mut frame)?.split_at_mut(edge_len);
    assert_eq!(edge.encode(edges)?, edges.len());
    assert_eq!(leaf.encode_ipc(leaves, true)?, leaves.len());
    assert_eq!(frame[prefix.frame_len()], 0xaa);
    assert_eq!(
        &frame[..20],
        &[
            1, 25, 3, 224, 0, 0, 0, 42, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1
        ]
    );

    let Response::Result {
        kind,
        id,
        found,
        chain,
        delegates,
    } = Response::decode(&frame[..prefix.frame_len()])?
    else {
        return Err(Error::Conflict);
    };
    assert_eq!((kind, id, found), (mt::ABD_VERIFY_RESULT, 42, 1));
    assert!(chain.iter().eq([edge]));
    assert!(delegates.iter().eq([leaf]));

    let mut short = vec![0xaa; prefix.frame_len() - 1];
    assert_eq!(prefix.encode(&mut short), Err(Error::Capacity));
    assert!(short.iter().all(|byte| *byte == 0xaa));
    Ok(())
}

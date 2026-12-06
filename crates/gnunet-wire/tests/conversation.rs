//! Conversation frame type, length and borrowed payload checks.

use gnunet_types::Error;
use gnunet_wire::official::{Frame, conversation::Message};

#[test]
fn peer_ring_borrows_its_wire_fields() -> Result<(), Error> {
    let wire = [
        0x00, 0x1b, 0x02, 0xe4, // 27 bytes, CONVERSATION_CADET_PHONE_RING
        0x00, 0x00, 0x00, 0x01, // reserved
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // expiration
        0x00, 0x00, 0x00, 0x02, // key extent
        0x00, 0x00, 0x00, 0x01, // signature extent
        0x41, 0x42, 0x43,
    ];
    let message = Message::decode_frame(Frame::decode(&wire)?)?;
    let Message::PeerRing {
        reserved,
        expiration,
        public_key,
        signature,
    } = message
    else {
        return Err(Error::Malformed);
    };
    assert_eq!((reserved, expiration), (1, 2));
    assert_eq!(public_key, b"AB");
    assert_eq!(signature, b"C");
    assert_eq!(public_key.as_ptr(), wire[24..].as_ptr());
    assert_eq!(signature.as_ptr(), wire[26..].as_ptr());
    let mut encoded = [0; 27];
    assert_eq!(message.encode(&mut encoded)?, wire.len());
    assert_eq!(encoded, wire);
    Ok(())
}

#[test]
fn unsupported_is_distinct_from_a_bad_known_payload() {
    let unknown = [0x00, 0x04, 0xff, 0xff];
    let malformed_pick_up = [0x00, 0x04, 0x02, 0xdc];
    let incomplete_unknown = [0x00, 0x05, 0xff, 0xff];
    assert!(matches!(Message::decode(&unknown), Err(Error::Unsupported)));
    assert!(matches!(
        Message::decode(&malformed_pick_up),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        Message::decode(&incomplete_unknown),
        Err(Error::Truncated)
    ));
}

#[test]
fn call_extent_includes_the_common_header_in_overflow_checks() {
    let mut call = [0; 108];
    call[..4].copy_from_slice(&[0x00, 0x6c, 0x02, 0xde]);
    call[104..108].copy_from_slice(&(u32::MAX - 104).to_be_bytes());
    let expected = if usize::BITS == 32 {
        Error::Overflow
    } else {
        Error::Malformed
    };
    assert!(matches!(Message::decode(&call), Err(actual) if actual == expected));
}

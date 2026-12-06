use super::*;
use crate::official::AbsoluteTime;
use crate::official::messenger::{
    KeyType, Request, SEND_PREFIX,
    body::Text,
    encode_send_prefix,
    envelope::{HEADER_LEN, Kind, SIGNATURE_LEN, Signature},
};

#[test]
fn detached_signing_preserves_the_official_frame() -> Result<(), Error> {
    const TEXT: &[u8] = b"original message";
    const MESSAGE_LEN: usize = HEADER_LEN + TEXT.len();
    let key = [0x55; 64];
    let timestamp = AbsoluteTime::from_micros(0x0123_4567_89ab_cdef);
    let sender = [0x11; 32];
    let previous = [0x22; 64];
    let profile = Profile::BIG_255;
    let body = Body::Text {
        text: Text::new(TEXT)?,
    };
    let unsigned = UnsignedHeader {
        timestamp,
        sender_id: &sender,
        previous: &previous,
        kind: body.kind(),
    };
    let mut packet = [0xcc; SEND_PREFIX + MESSAGE_LEN];
    let (ipc, frame) = packet.split_at_mut(SEND_PREFIX);
    assert_eq!(body.encode(profile, &mut frame[HEADER_LEN..])?, TEXT.len());
    let hash_start = frame.as_ptr().wrapping_add(SIGNATURE_LEN);
    let input = prepare_signing(unsigned, profile, frame)?.expose();
    assert_eq!(input.as_ptr(), hash_start);
    assert_eq!(&input[..8], &timestamp.to_be_bytes());
    assert_eq!(&input[8..40], &sender);
    assert_eq!(&input[40..104], &previous);
    assert_eq!(&input[104..108], &12u32.to_be_bytes());
    assert_eq!(&input[108..], TEXT);
    assert_eq!(&frame[..SIGNATURE_LEN], &[0xcc; SIGNATURE_LEN]);

    let mut tag = [0xab; SIGNATURE_LEN];
    tag[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let signature = Signature::new(&tag)?;
    envelope::write_signature(signature, frame)?;
    let mut reference_message = [0; MESSAGE_LEN];
    encode(
        Header {
            signature,
            timestamp,
            sender_id: &sender,
            previous: &previous,
            kind: body.kind(),
        },
        body,
        profile,
        padding::Encode::Absent,
        &mut reference_message,
    )?;
    assert_eq!(&*frame, &reference_message);

    assert_eq!(encode_send_prefix(&key, frame.len(), ipc)?, SEND_PREFIX);
    let mut reference_packet = [0; SEND_PREFIX + MESSAGE_LEN];
    let len = Request::Send {
        key: &key,
        message: SensitiveBytes::new(&reference_message),
    }
    .encode(&mut reference_packet)?;
    assert_eq!(len, packet.len());
    assert_eq!(packet, reference_packet);
    Ok(())
}

#[test]
fn malformed_draft_and_oversize_send_preserve_output() {
    let mut frame = [0xcc; HEADER_LEN + 1];
    let unsigned = UnsignedHeader {
        timestamp: AbsoluteTime::from_micros(0),
        sender_id: &[0; 32],
        previous: &[0; 64],
        kind: Kind::LEAVE,
    };
    assert!(matches!(
        prepare_signing(unsigned, Profile::BIG_255, &mut frame),
        Err(Error::Truncated)
    ));
    assert_eq!(frame, [0xcc; HEADER_LEN + 1]);

    let mut prefix = [0xdd; SEND_PREFIX];
    assert_eq!(
        encode_send_prefix(&[0; 64], usize::from(u16::MAX), &mut prefix),
        Err(Error::TooLarge)
    );
    assert_eq!(prefix, [0xdd; SEND_PREFIX]);
}

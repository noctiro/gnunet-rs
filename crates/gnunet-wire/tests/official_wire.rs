//! Independent C-layout and adversarial-boundary checks for official GNUnet wire bytes.
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, Frame, Frames, MAX_MESSAGE_SIZE, MessageHeader, MessageType, RelativeTime,
    SignaturePurpose,
    dht::{GetMessage, Path, PutMessage, ResultMessage, RouteOptions},
    message_type,
};

#[test]
fn c_preprocessed_message_registry_matches_every_pinned_assignment() -> Result<(), Error> {
    let rows = include_str!("official_vectors/message-registry.tsv");
    assert_eq!(message_type::REGISTRY.len(), 677);
    assert_eq!(rows.lines().count(), 677);
    for (line, &(name, value)) in rows.lines().zip(message_type::REGISTRY) {
        let (c_name, c_value) = line.split_once('\t').ok_or(Error::Malformed)?;
        assert_eq!(c_name, name);
        assert_eq!(
            c_value.parse::<u16>().map_err(|_| Error::Malformed)?,
            value.value()
        );
    }
    // Independent literal protocol numbers, rather than only regenerated names.
    assert_eq!(message_type::DHT_P2P_PUT.value(), 146);
    assert_eq!(message_type::DHT_P2P_GET.value(), 147);
    assert_eq!(message_type::DHT_P2P_RESULT.value(), 148);
    assert_eq!(message_type::STATISTICS_GET.value(), 169);
    assert_eq!(message_type::GNS_LOOKUP.value(), 500);
    Ok(())
}

#[test]
fn header_frame_and_unknown_types_use_exact_c_size_type_order() -> Result<(), Error> {
    let wire = [0, 7, 0xf1, 0x23, 0xab, 0xcd, 0xef];
    let frame = Frame::decode(&wire)?;
    assert_eq!(frame.header().size(), 7);
    assert_eq!(frame.header().payload_len(), 3);
    assert_eq!(frame.header().message_type(), MessageType::new(0xf123));
    assert_eq!(frame.payload(), &[0xab, 0xcd, 0xef]);
    assert_eq!(frame.payload().as_ptr(), wire[4..].as_ptr());
    let mut output = [0; 7];
    assert_eq!(frame.encode(&mut output)?, 7);
    assert_eq!(output, wire);
    let mut short = [0xa5; 6];
    assert_eq!(frame.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [0xa5; 6]);
    for length in 0..wire.len() {
        assert_eq!(Frame::decode(&wire[..length]), Err(Error::Truncated));
    }
    for size in 0..4 {
        assert_eq!(
            MessageHeader::decode(&[0, size, 0, 1]),
            Err(Error::InvalidInput)
        );
    }
    assert_eq!(
        MessageHeader::from_total_size(MessageType::new(1), 65536),
        Err(Error::TooLarge)
    );
    assert_eq!(
        MessageHeader::new(MessageType::new(1), usize::MAX),
        Err(Error::Overflow)
    );
    Ok(())
}

#[test]
fn framed_stream_preserves_incomplete_and_invalid_suffix_without_false_eof() -> Result<(), Error> {
    let input = [0, 4, 0, 1, 0, 5, 0, 2, 0xaa, 0, 9, 0, 3, 0xbb];
    assert_eq!(Frame::decode(&input), Err(Error::InvalidInput));
    let mut stream = Frames::new(&input);
    assert_eq!(
        stream
            .next()
            .ok_or(Error::NotFound)??
            .header()
            .message_type()
            .value(),
        1
    );
    assert_eq!(stream.next().ok_or(Error::NotFound)??.payload(), &[0xaa]);
    assert_eq!(stream.next(), Some(Err(Error::Truncated)));
    assert_eq!(stream.remaining(), &input[9..]);
    assert_eq!(stream.next(), None);
    assert_eq!(stream.next(), None);
    let mut malformed = Frames::new(&[0, 3, 0, 1, 0, 4, 0, 2]);
    assert_eq!(malformed.next(), Some(Err(Error::InvalidInput)));
    assert_eq!(malformed.remaining(), &[0, 3, 0, 1, 0, 4, 0, 2]);
    assert_eq!(malformed.next(), None);
    assert_eq!(Frames::new(&[]).next(), None);
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn abandoned_prefix_is_erased_before_the_original_frame_is_offered_again() -> Result<(), Error> {
    use gnunet_wire::official::FrameBuffer;
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    const PREFIX: usize = 4;
    const WIRE: &[u8] = &[0, 5, 0, 99, 1];
    let mut original = FrameBuffer::copy_from(WIRE, PREFIX + 2)?;
    let capacity = original.retained_bytes();
    let wire_ptr = original.as_ptr();
    let mut input = original.input();

    assert!(matches!(
        input.try_take_buffer_with_prefix(PREFIX, capacity, |bytes| {
            bytes[..PREFIX].fill(0x55);
            Err::<(), _>(Error::Conflict)
        }),
        Err(Error::Conflict)
    ));
    let mut wrote_draft = false;
    let interruption = catch_unwind(AssertUnwindSafe(|| {
        input.try_take_buffer_with_prefix(PREFIX, capacity, |bytes| -> Result<(), Error> {
            assert_eq!(bytes[..PREFIX], [0; PREFIX]);
            bytes[..PREFIX].fill(0xaa);
            wrote_draft = true;
            resume_unwind(Box::new("abort prefix"))
        })
    }));
    assert!(interruption.is_err());
    assert!(wrote_draft);
    assert_eq!(input.bytes(), WIRE);

    let (frame, ()) = input
        .try_take_buffer_with_prefix(PREFIX, capacity, |bytes| {
            assert_eq!(bytes[..PREFIX], [0; PREFIX]);
            bytes[..PREFIX].fill(0x99);
            Ok::<_, Error>(())
        })?
        .ok_or(Error::NotReady)?;
    assert!(original.is_empty());
    assert_eq!(frame[..PREFIX], [0x99; PREFIX]);
    assert_eq!(&frame[PREFIX..], WIRE);
    assert_eq!(frame[PREFIX..].as_ptr(), wire_ptr);
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn retained_input_moves_spare_capacity_only_when_it_fits() -> Result<(), Error> {
    use gnunet_wire::official::FrameBuffer;

    let wire = [0, 5, 0, 1, 0x5a];
    let prefix = [0xa5, 0xa5];
    let mut original = Vec::with_capacity(64);
    original.extend_from_slice(&prefix);
    original.extend_from_slice(&wire);
    let mut buffer = FrameBuffer::from(original);
    let capacity = buffer.retained_bytes();
    let mut input = buffer.input();
    input.skip_prefix(prefix.len())?;
    let original = input.bytes().as_ptr();

    let (compact, reported) = input.try_retain_with(capacity - 1, |bytes, retained| {
        assert_eq!(bytes, wire);
        Ok(retained)
    })?;
    assert_eq!(compact.bytes(), wire);
    assert_eq!(compact.retained_bytes(), reported);
    assert!(compact.retained_bytes() < capacity);
    assert_ne!(compact.bytes().as_ptr(), original);
    assert_eq!(input.bytes().as_ptr(), original);

    assert!(matches!(
        input.try_retain_with(capacity, |bytes, retained| {
            assert_eq!(bytes.as_ptr(), original);
            assert_eq!(retained, capacity);
            Err::<(), _>(Error::Conflict)
        }),
        Err(Error::Conflict)
    ));
    assert_eq!(input.bytes(), wire);
    assert_eq!(input.bytes().as_ptr(), original);

    let (retained, (size, reported)) = input.try_retain_with(capacity, |bytes, retained| {
        Ok((Frame::decode(bytes)?.header().size(), retained))
    })?;
    assert_eq!(size, wire.len());
    assert_eq!(retained.bytes(), wire);
    assert_eq!(retained.bytes().as_ptr(), original);
    assert_eq!(retained.retained_bytes(), capacity);
    assert_eq!(retained.retained_bytes(), reported);
    assert!(input.bytes().is_empty());
    assert!(buffer.bytes().is_empty());
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn prepending_moves_bounded_backing_and_resets_the_original_owner() -> Result<(), Error> {
    use gnunet_wire::official::{FrameBuffer, FrameStorage};

    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(b"HIDDEN!incoming payload");
    let mut owner = FrameBuffer::from(bytes);
    owner.try_set_extent(b"incoming payload".len(), b"HIDDEN!".len())?;
    let address = owner.as_ptr();
    let capacity = owner.retained_bytes();

    let copy = FrameStorage::try_prepend(&mut owner.input(), b"OUT", capacity - 1, false)?;
    assert_eq!(copy.bytes(), b"OUTincoming payload");
    assert_eq!(owner.as_ptr(), address);
    assert_eq!(&*owner, b"incoming payload");

    let moved = FrameStorage::try_prepend(&mut owner.input(), b"OUT", capacity, true)?;
    assert_eq!(moved.retained_bytes(), capacity);
    assert_eq!(moved.bytes(), b"OUTincoming payload");
    assert_eq!(moved.bytes()[b"OUT".len()..].as_ptr(), address);
    assert!(owner.is_empty());
    assert_eq!(owner.retained_bytes(), 0);

    let mut empty = FrameStorage::from(owner.freeze());
    assert!(!empty.try_overwrite(b"x"));
    assert!(empty.try_overwrite(b""));
    Ok(())
}

#[test]
fn maximum_frame_size_is_supported_without_wrapping_65536_to_zero() -> Result<(), Error> {
    let payload = [0x5a; MAX_MESSAGE_SIZE - 4];
    let frame = Frame::new(MessageType::new(0xffff), &payload)?;
    let mut encoded = [0; MAX_MESSAGE_SIZE];
    assert_eq!(frame.encode(&mut encoded)?, 65535);
    assert_eq!(&encoded[..4], &[0xff, 0xff, 0xff, 0xff]);
    assert_eq!(Frame::decode(&encoded)?.payload(), &payload);
    let oversized = [0; MAX_MESSAGE_SIZE - 3];
    assert_eq!(
        Frame::new(MessageType::new(1), &oversized),
        Err(Error::TooLarge)
    );
    Ok(())
}

#[test]
fn purpose_header_and_microseconds_match_c_and_preserve_forever() -> Result<(), Error> {
    let bytes = include_bytes!("official_vectors/signature-purpose.bin");
    assert_eq!(bytes, &[0, 0, 0, 16, 1, 2, 3, 4]);
    let purpose = SignaturePurpose::decode(bytes)?;
    assert_eq!(purpose, SignaturePurpose::new(0x01020304, 8)?);
    purpose.validate_signed_size(16)?;
    assert_eq!(purpose.validate_signed_size(15), Err(Error::InvalidInput));
    let mut output = [0; 8];
    purpose.encode(&mut output)?;
    assert_eq!(&output, bytes);
    let mut short = [0xa5; 7];
    assert_eq!(purpose.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [0xa5; 7]);
    assert_eq!(
        SignaturePurpose::decode(&[0, 0, 0, 7, 0, 0, 0, 1]),
        Err(Error::InvalidInput)
    );
    assert_eq!(SignaturePurpose::decode(&[0; 7]), Err(Error::Truncated));
    assert_eq!(SignaturePurpose::decode(&[0; 9]), Err(Error::InvalidInput));
    let time = AbsoluteTime::decode(&[1, 2, 3, 4, 5, 6, 7, 8])?;
    assert_eq!(time.as_micros(), 0x0102030405060708);
    assert_eq!(time.to_be_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(AbsoluteTime::decode(&[0xff; 8])?, AbsoluteTime::NEVER);
    assert!(AbsoluteTime::NEVER.is_never());
    assert!(RelativeTime::decode(&[0xff; 8])?.is_forever());
    assert_eq!(RelativeTime::decode(&[0; 8])?, RelativeTime::ZERO);
    assert_eq!(AbsoluteTime::decode(&[0; 9]), Err(Error::InvalidInput));
    assert_eq!(AbsoluteTime::decode(&[0; 7]), Err(Error::Truncated));
    Ok(())
}

#[test]
fn c_get_vector_decodes_32_bit_block_type_and_distinct_variable_fields() -> Result<(), Error> {
    let bytes = include_bytes!("official_vectors/dht-get.bin");
    assert_eq!(bytes.len(), 215);
    assert_eq!(
        &bytes[..16],
        &[0, 215, 0, 147, 1, 2, 3, 4, 0, 0x47, 0, 9, 0, 11, 0, 3]
    );
    let get = GetMessage::decode(bytes)?;
    assert_eq!(get.block_type, 0x01020304);
    assert_eq!(get.options.bits(), 0x47);
    assert_eq!(get.hop_count, 9);
    assert_eq!(get.desired_replication_level, 11);
    assert_eq!(get.peer_bloom, &[0xa5; 128]);
    assert_eq!(get.key, &[0xb6; 64]);
    assert_eq!(get.result_filter, &[0xab, 0xcd, 0xef]);
    assert_eq!(get.extended_query, b"abc?");
    assert_eq!(get.result_filter.as_ptr(), bytes[208..].as_ptr());
    let mut encoded = [0; 215];
    get.encode(&mut encoded)?;
    assert_eq!(&encoded, bytes);
    let mut short = [7; 214];
    assert_eq!(get.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [7; 214]);
    for length in 0..bytes.len() {
        assert_eq!(GetMessage::decode(&bytes[..length]), Err(Error::Truncated));
    }
    let mut bad = *bytes;
    bad[14..16].copy_from_slice(&[0xff; 2]);
    assert_eq!(GetMessage::decode(&bad), Err(Error::Truncated));
    bad = *bytes;
    bad[3] = 146;
    assert_eq!(GetMessage::decode(&bad), Err(Error::Unsupported));
    Ok(())
}

#[test]
fn c_put_vectors_preserve_microseconds_bloom_path_and_sender_signature_order() -> Result<(), Error>
{
    let plain = include_bytes!("official_vectors/dht-put.bin");
    assert_eq!(
        &plain[..16],
        &[0, 220, 0, 146, 1, 2, 3, 4, 0, 0x41, 0, 9, 0, 11, 0, 0]
    );
    let put = PutMessage::decode(plain)?;
    assert_eq!(put.block_type, 0x01020304);
    assert_eq!(put.expiration.as_micros(), 0x0102030405060708);
    assert_eq!(put.options.bits(), 0x41);
    assert!(put.put_path.is_empty());
    assert_eq!(put.truncated_peer, None);
    assert_eq!(put.sender_signature, None);
    assert_eq!(put.payload, &[0xde, 0xad, 0xbe, 0xef]);
    let mut encoded = [0; 220];
    put.encode(&mut encoded)?;
    assert_eq!(&encoded, plain);
    let tracked = include_bytes!("official_vectors/dht-put-tracked.bin");
    let put = PutMessage::decode(tracked)?;
    assert_eq!(
        put.options,
        RouteOptions::DEMULTIPLEX_EVERYWHERE | RouteOptions::RECORD_ROUTE | RouteOptions::TRUNCATED
    );
    assert_eq!(put.truncated_peer, Some(&[0xc7; 32]));
    assert_eq!(put.sender_signature, Some(&[0x9a; 64]));
    assert_eq!(put.put_path.len(), 1);
    let element = put.put_path.elements().next().ok_or(Error::NotFound)?;
    assert_eq!(element.signature(), &[0xd8; 64]);
    assert_eq!(element.signer(), &[0xe9; 32]);
    let mut encoded = [0; 412];
    put.encode(&mut encoded)?;
    assert_eq!(&encoded, tracked);
    let mut short = [0xa5; 411];
    assert_eq!(put.encode(&mut short), Err(Error::Capacity));
    assert_eq!(short, [0xa5; 411]);
    let inconsistent = PutMessage {
        sender_signature: None,
        ..put
    };
    assert_eq!(inconsistent.encode(&mut encoded), Err(Error::InvalidInput));
    assert_eq!(&encoded, tracked);
    let mut zero_type = *plain;
    zero_type[4..8].fill(0);
    assert_eq!(PutMessage::decode(&zero_type), Err(Error::InvalidInput));
    for length in 0..tracked.len() {
        assert!(PutMessage::decode(&tracked[..length]).is_err());
    }
    Ok(())
}

#[test]
fn c_result_vector_preserves_opaque_reserved_and_rejects_impossible_path_counts()
-> Result<(), Error> {
    let bytes = include_bytes!("official_vectors/dht-result-tracked.bin");
    assert_eq!(bytes.len(), 380);
    assert_eq!(
        &bytes[..16],
        &[1, 0x7c, 0, 148, 1, 2, 3, 4, 0, 0, 0, 11, 0, 1, 0, 1]
    );
    let result = ResultMessage::decode(bytes)?;
    assert_eq!(result.expiration.as_micros(), 0x0102030405060708);
    assert_eq!(result.put_path.len(), 1);
    assert_eq!(result.get_path.len(), 1);
    assert_eq!(
        result
            .put_path
            .elements()
            .next()
            .ok_or(Error::NotFound)?
            .signer(),
        &[0xe9; 32]
    );
    assert_eq!(
        result
            .get_path
            .elements()
            .next()
            .ok_or(Error::NotFound)?
            .signature(),
        &[0xea; 64]
    );
    assert_eq!(
        result
            .get_path
            .elements()
            .next()
            .ok_or(Error::NotFound)?
            .signer(),
        &[0xfb; 32]
    );
    assert_eq!(result.payload, &[0xde, 0xad, 0xbe, 0xef]);
    let mut encoded = [0; 380];
    result.encode(&mut encoded)?;
    assert_eq!(&encoded, bytes);
    for length in 0..bytes.len() {
        assert_eq!(
            ResultMessage::decode(&bytes[..length]),
            Err(Error::Truncated)
        );
    }
    let mut bad = *bytes;
    bad[8] = 1;
    // The reference receiver checks path extents, not this reserved value.
    // Keep Rust's existing opaque-field policy without changing originators.
    let preserved = ResultMessage::decode(&bad)?;
    assert_eq!(preserved.reserved, 0x0100);
    preserved.encode(&mut encoded)?;
    assert_eq!(encoded, bad);
    bad = *bytes;
    bad[12..14].copy_from_slice(&[0xff; 2]);
    assert_eq!(ResultMessage::decode(&bad), Err(Error::Truncated));
    bad = *bytes;
    bad[14..16].copy_from_slice(&[0xff; 2]);
    assert_eq!(ResultMessage::decode(&bad), Err(Error::Truncated));
    assert_eq!(Path::new(&[0; 95]), Err(Error::InvalidInput));
    Ok(())
}

#[test]
fn dht_size_quotes_refuse_oversized_messages_before_any_output_change() -> Result<(), Error> {
    let bytes = include_bytes!("official_vectors/dht-get.bin");
    let get = GetMessage::decode(bytes)?;
    let oversized = [0; 65535];
    let get = GetMessage {
        extended_query: &oversized,
        ..get
    };
    assert_eq!(get.encoded_len(), Err(Error::TooLarge));
    let mut destination = [0xa5; 32];
    assert_eq!(get.encode(&mut destination), Err(Error::TooLarge));
    assert_eq!(destination, [0xa5; 32]);
    let put = PutMessage::decode(include_bytes!("official_vectors/dht-put.bin"))?;
    assert_eq!(
        PutMessage {
            payload: &oversized,
            ..put
        }
        .encode(&mut destination),
        Err(Error::TooLarge)
    );
    assert_eq!(destination, [0xa5; 32]);
    let result = ResultMessage::decode(include_bytes!("official_vectors/dht-result-tracked.bin"))?;
    assert_eq!(
        ResultMessage {
            payload: &oversized,
            ..result
        }
        .encode(&mut destination),
        Err(Error::TooLarge)
    );
    assert_eq!(destination, [0xa5; 32]);
    Ok(())
}

#[test]
fn complete_frame_sizes_cannot_hide_truncated_dht_metadata() -> Result<(), Error> {
    // Rewrite the advertised size as well, so the common frame is complete and
    // rejection is owned by each DHT codec rather than only the framing layer.
    let mut get = *include_bytes!("official_vectors/dht-get.bin");
    for size in 4..211 {
        get[..2].copy_from_slice(
            &u16::try_from(size)
                .map_err(|_| Error::Overflow)?
                .to_be_bytes(),
        );
        assert_eq!(GetMessage::decode(&get[..size]), Err(Error::Truncated));
    }
    let mut put = *include_bytes!("official_vectors/dht-put-tracked.bin");
    for size in 4..408 {
        put[..2].copy_from_slice(
            &u16::try_from(size)
                .map_err(|_| Error::Overflow)?
                .to_be_bytes(),
        );
        assert_eq!(PutMessage::decode(&put[..size]), Err(Error::Truncated));
    }
    let mut result = *include_bytes!("official_vectors/dht-result-tracked.bin");
    for size in 4..376 {
        result[..2].copy_from_slice(
            &u16::try_from(size)
                .map_err(|_| Error::Overflow)?
                .to_be_bytes(),
        );
        assert_eq!(
            ResultMessage::decode(&result[..size]),
            Err(Error::Truncated)
        );
    }
    Ok(())
}

fn communicator_string_fixture(kind: u16, prefix: usize, field: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; prefix + field.len()];
    let length = bytes.len() as u16;
    bytes[..2].copy_from_slice(&length.to_be_bytes());
    bytes[2..4].copy_from_slice(&kind.to_be_bytes());
    if kind == 1204 {
        bytes[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
    }
    bytes[prefix..].copy_from_slice(field);
    bytes
}

#[test]
fn communicator_string_checks_follow_each_c_handler_contract() -> Result<(), Error> {
    use gnunet_wire::official::communicator::{Request, Response};
    // Fixed reference handlers all use GNUNET_MQ_check_zero_termination:
    // the first NUL must be the final byte. No UTF-8 policy is implied.
    for (kind, prefix) in [
        (1211u16, 12usize),
        (1200, 20),
        (1204, 64),
        (1206, 40),
        (1253, 44),
    ] {
        let decode = |bytes: &[u8]| -> Result<(), Error> {
            if matches!(kind, 1206 | 1253) {
                Response::decode(bytes).map(|_| ())
            } else {
                Request::decode(bytes).map(|_| ())
            }
        };
        for field in [b"\0".as_slice(), b"unix\0", &[0xff, 0]] {
            decode(&communicator_string_fixture(kind, prefix, field))?;
        }
        for field in [b"unix".as_slice(), b"unix\0tail\0", b"\0\0", b"unix\0tail"] {
            assert!(decode(&communicator_string_fixture(kind, prefix, field)).is_err());
        }
        let empty = communicator_string_fixture(kind, prefix, &[]);
        assert_eq!(decode(&empty).is_ok(), kind == 1211);
        let mut maximum = vec![b'x'; usize::from(u16::MAX) - prefix];
        *maximum.last_mut().ok_or(Error::Capacity)? = 0;
        let maximum = communicator_string_fixture(kind, prefix, &maximum);
        assert_eq!(maximum.len(), usize::from(u16::MAX));
        decode(&maximum)?;
    }
    Ok(())
}

#[test]
fn communicator_queue_create_encodes_opaque_id_and_borrows_address() -> Result<(), Error> {
    use gnunet_wire::official::communicator::{QueueCreate, Response};

    let address = b"unix-\xff\x80";
    let id = [0x80, 0, 0xff, 0x51];
    let peer = [0x2d; 32];
    let request = QueueCreate::new(id, peer, address)?;
    let mut expected = communicator_string_fixture(1206, 40, b"unix-\xff\x80\0");
    expected[4..8].copy_from_slice(&id);
    expected[8..40].copy_from_slice(&peer);
    let n = request.encoded_len();
    let mut output = vec![0xa5; n + 1];
    assert_eq!(request.encode(&mut output)?, n);
    assert_eq!(output[n], 0xa5);
    let frame = &output[..n];
    assert_eq!(frame, expected.as_slice());
    let decoded = QueueCreate::decode(frame)?;
    assert_eq!(decoded, request);
    assert!(core::ptr::eq(decoded.address(), &frame[40..n - 1]));
    assert_eq!(
        Response::decode(frame)?,
        Response::Create(id, peer, address)
    );
    assert_eq!(QueueCreate::decode(&output), Err(Error::InvalidInput));
    assert_eq!(QueueCreate::decode(&frame[..n - 1]), Err(Error::Truncated));
    Ok(())
}

#[test]
fn communicator_queue_create_checks_bounds_before_writing() -> Result<(), Error> {
    use gnunet_wire::official::communicator::QueueCreate;

    let oversized = vec![b'x'; MAX_MESSAGE_SIZE - 40];
    let id = [0; 4];
    let peer = [8; 32];
    let request = QueueCreate::new(id, peer, &oversized[..oversized.len() - 1])?;
    let mut frame = vec![0xa5; MAX_MESSAGE_SIZE];
    let (_, short) = frame.split_at_mut(1);
    assert_eq!(request.encode(short), Err(Error::Capacity));
    assert!(frame.iter().all(|&byte| byte == 0xa5));
    assert_eq!(request.encode(&mut frame)?, MAX_MESSAGE_SIZE);
    assert_eq!(QueueCreate::decode(&frame)?, request);

    assert_eq!(QueueCreate::new(id, peer, &oversized), Err(Error::Overflow));
    assert_eq!(
        QueueCreate::new(id, peer, b"tcp-first\0second"),
        Err(Error::InvalidInput)
    );

    let request = QueueCreate::new(id, peer, b"")?;
    let n = request.encode(&mut frame)?;
    assert_eq!(n, 41);
    assert_eq!(QueueCreate::decode(&frame[..n])?, request);
    Ok(())
}

#[test]
fn communicator_backchannel_retains_first_byte_string_without_utf8_or_unique_nul_policy()
-> Result<(), Error> {
    use gnunet_wire::official::communicator::Request;
    let inner = [0, 4, 0, 71];
    // Unlike the strict field macro, check_communicator_backchannel checks only
    // the final NUL; the handler consumes the first byte string with strlen.
    for name in [b"unix\0tail\0".as_slice(), &[0xff, 0, 0xfe, 0], b"\0\0"] {
        let mut bytes = communicator_string_fixture(1212, 44, name);
        bytes[40..44].copy_from_slice(&inner);
        let Request::Backchannel {
            message,
            communicator,
            ..
        } = Request::decode(&bytes)?
        else {
            return Err(Error::Malformed);
        };
        let end = name.iter().position(|b| *b == 0).ok_or(Error::Malformed)?;
        assert_eq!(message, inner);
        assert_eq!(message.as_ptr(), bytes[40..].as_ptr());
        assert_eq!(communicator, &name[..end]);
        assert_eq!(communicator.as_ptr(), bytes[44..].as_ptr());
        *bytes.last_mut().ok_or(Error::Capacity)? = b'x';
        assert!(Request::decode(&bytes).is_err());
    }
    Ok(())
}

#[test]
fn communicator_backchannel_can_write_directly_into_reused_storage() -> Result<(), Error> {
    use gnunet_wire::official::communicator::{
        BackchannelIncoming, BackchannelRequest, Request, Response,
    };

    let inner = [0, 4, 0, 71];
    let peer = [0xe3; 32];
    let envelope = BackchannelRequest::new(peer, inner.len(), b"udp")?;
    let request = Request::Backchannel {
        peer,
        message: &inner,
        communicator: b"udp",
    };
    let mut expected = communicator_string_fixture(1212, 44, b"udp\0");
    expected[8..40].copy_from_slice(&peer);
    expected[40..44].copy_from_slice(&inner);
    let mut output = [0xa5; 49];
    assert_eq!(envelope.prepare(&mut output[..47]), Err(Error::Capacity));
    assert_eq!(output, [0xa5; 49]);
    assert_eq!(envelope.encoded_len(), expected.len());
    let (len, body) = envelope.prepare(&mut output)?;
    assert_eq!(body, [0xa5; 4]);
    body.copy_from_slice(&inner);
    assert_eq!(&output[..len], expected);
    assert_eq!(output[len], 0xa5);
    output.fill(0xa5);
    assert_eq!(request.encode(&mut output)?, len);
    assert_eq!(&output[..len], expected);
    assert_eq!(output[len], 0xa5);

    let mut incoming = expected;
    incoming.truncate(44);
    incoming[..2].copy_from_slice(&44_u16.to_be_bytes());
    incoming[2..4].copy_from_slice(&1220_u16.to_be_bytes());
    incoming[4] = 1;
    let frame = Frame::decode(&incoming)?;
    let view = BackchannelIncoming::from_frame(frame)?;
    assert_eq!(view.reserved(), [1, 0, 0, 0]);
    assert_eq!(view.peer(), peer);
    assert!(core::ptr::eq(view.message(), &incoming[40..]));
    assert_eq!(
        Response::from_frame(frame)?,
        Response::Backchannel(peer, &inner)
    );
    incoming.truncate(43);
    incoming[..2].copy_from_slice(&43_u16.to_be_bytes());
    assert_eq!(
        BackchannelIncoming::from_frame(Frame::decode(&incoming)?),
        Err(Error::Truncated)
    );
    Ok(())
}

#[test]
fn communicator_fixed_callbacks_preserve_raw_bits_and_refuse_extended_frames() -> Result<(), Error>
{
    use gnunet_wire::official::communicator::Request;
    for status in [i32::MIN, -1, 0, 1, i32::MAX] {
        let request = Request::Sent {
            message_id: [0xa5; 8],
            queue: u32::MAX,
            peer: [0xe3; 32],
            status,
        };
        let mut bytes = vec![0; request.encoded_len()?];
        request.encode(&mut bytes)?;
        assert_eq!(Request::decode(&bytes)?, request);
        assert_eq!(&bytes[4..8], &status.to_be_bytes());
        bytes.push(0);
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_be_bytes());
        assert_eq!(Request::decode(&bytes), Err(Error::Malformed));
    }
    for request in [
        Request::Created([0x91; 4], true),
        Request::Created([0x82; 4], false),
        Request::BurstFinished,
    ] {
        let mut bytes = vec![0; request.encoded_len()?];
        request.encode(&mut bytes)?;
        assert_eq!(Request::decode(&bytes)?, request);
        bytes.push(0);
        let length = bytes.len() as u16;
        bytes[..2].copy_from_slice(&length.to_be_bytes());
        assert_eq!(Request::decode(&bytes), Err(Error::Malformed));
    }
    Ok(())
}

#[test]
fn transport_preferences_preserve_the_full_network_order_byte_rate() -> Result<(), Error> {
    use gnunet_types::Bandwidth;
    use gnunet_wire::official::transport_application::{PREFERENCE_BYTES, Preference, Request};
    let background = Preference::background([0x5a; 32]);
    assert_eq!(background.requested_bandwidth(), Bandwidth::ZERO);
    for raw in [0_u32, 0x0102_0304, u32::MAX] {
        let rate = Bandwidth::from_bytes_per_second(raw);
        let preference = background.with_bandwidth(rate);
        assert_eq!(preference.bandwidth, raw);
        for request in [Request::Suggest(preference), Request::Cancel(preference)] {
            let mut output = [0xa5; PREFERENCE_BYTES];
            assert_eq!(request.encode(&mut output[..43]), Err(Error::Capacity));
            assert_eq!(output, [0xa5; PREFERENCE_BYTES]);
            assert_eq!(request.encode(&mut output)?, 44);
            assert_eq!(&output[40..], &raw.to_be_bytes());
            assert_eq!(Request::decode(&output)?, request);
        }
    }
    Ok(())
}

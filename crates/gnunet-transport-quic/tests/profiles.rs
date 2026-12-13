//! Public metadata/format model only. No runtime, key, TLS or QUIC execution.
use core::task::Poll;
use gnunet_transport_quic::{Instance, Role, frame, h3, raw, tx};
use gnunet_types::{Error, MonoInstant};

#[test]
fn address_ports_are_unsigned_decimal_with_optional_zero_padding() -> Result<(), Error> {
    use gnunet_transport_quic::address::Address;

    for endpoint in ["quic-192.0.2.1:", "http3-[2001:db8::1]:"] {
        for (port, expected) in [("0", 0), ("0000000000000000065535", 65535)] {
            let address = Address::decode(format!("{endpoint}{port}").as_bytes())?;
            assert_eq!(address.socket().port(), expected);
        }
        for invalid in ["", "+1", "-0", " 1", "65536", "42x", "１２"] {
            assert_eq!(
                Address::decode(format!("{endpoint}{invalid}").as_bytes()),
                Err(Error::Malformed)
            );
        }
    }
    assert_eq!(
        Address::decode(b"other-127.0.0.1:80"),
        Err(Error::Unsupported)
    );
    for invalid in [
        "quic-[::1%0]:80",
        "http3-[fe80::1%3]:443",
        "quic-::1:80",
        "quic-192.0.2.1:1\0",
        "quic-127.0.0.1:1\0x",
        "other-\0",
    ] {
        assert_eq!(Address::decode(invalid.as_bytes()), Err(Error::Malformed));
    }
    Ok(())
}

#[test]
fn content_length_is_canonical_and_short_buffers_are_untouched() -> Result<(), Error> {
    let mut bytes = [0x55; 5];
    assert_eq!(h3::decimal(65535, &mut bytes[..4]), Err(Error::Capacity));
    assert_eq!(bytes, [0x55; 5]);
    assert_eq!(h3::decimal(65535, &mut bytes)?, b"65535");
    assert_eq!(h3::decimal(0, &mut bytes)?, b"0");
    assert_eq!(&bytes, b"05535");
    Ok(())
}

#[test]
fn raw_frames_and_original_leases() -> Result<(), Error> {
    let original = Instance::new();
    let mut slab = [0u8; 64];
    let mut raw = raw::Connection::new(
        &original,
        b"hq-interop",
        MonoInstant(1),
        &mut slab,
        raw::Options {
            local: [9; 32],
            role: Role::Acceptor,
            until: MonoInstant(1000),
            max_frame: 64,
        },
    )?;
    assert_eq!(raw.push(4, &[7; 13], MonoInstant(2))?.consumed, 13);
    let claim = raw.push(4, &[7; 19], MonoInstant(3))?;
    assert_eq!(claim.claim.map(|p| p.0), Some([7; 32]));
    let message = [0, 6, 0, 1, 42, 43];
    assert!(!raw.push(4, &message[..1], MonoInstant(4))?.frame);
    assert!(raw.push(4, &message[1..], MonoInstant(5))?.frame);
    assert_eq!(raw.frame(MonoInstant(5))?, message);
    assert_eq!(raw.push(4, &message, MonoInstant(5))?.consumed, 0);
    assert_eq!(raw.release_frame()?, 6);
    raw.finish(4)?;
    assert!(raw.finished());
    let mut frame_slab = [0; 64];
    let mut decoder = frame::Decoder::new(&mut frame_slab, 64)?;
    assert_eq!(decoder.push(&[0, 4, 0, 1, 0, 4, 0, 2])?.consumed, 4);
    assert_eq!(decoder.release()?, 4);
    let mut cursor = tx::Cursor::frame(&message)?;
    assert!(!cursor.accepted(2)?);
    assert_eq!(cursor.pending()?, &message[2..]);
    assert_eq!(cursor.cancel(), tx::Canceled::ProviderAccepted { bytes: 2 });
    Ok(())
}

#[test]
fn raw_receive_holds_frames_and_preserves_the_next_read_suffix() -> Result<(), Error> {
    const NOW: MonoInstant = MonoInstant(1);
    const STREAM: u64 = raw::STREAM_ID;
    fn receive(
        connection: &mut raw::Connection<'_, '_>,
        input: &mut &[u8],
        available: usize,
    ) -> Poll<Result<Option<raw::Progress>, Error>> {
        connection.poll_receive(STREAM, NOW, |window| {
            let count = window.len().min(input.len()).min(available);
            let (read, rest) = input.split_at(count);
            window[..count].copy_from_slice(read);
            *input = rest;
            Poll::Ready(Ok(count))
        })
    }

    let instance = Instance::new();
    let mut slab = [0; 12];
    let mut connection = raw::Connection::new(
        &instance,
        raw::ALPNS[0],
        NOW,
        &mut slab,
        raw::Options {
            local: [3; 32],
            role: Role::Acceptor,
            until: MonoInstant(10),
            max_frame: 12,
        },
    )?;
    let frames = [
        &[0, 4, 0, 1][..],
        &[0, 10, 0, 2, 31, 32, 33, 34, 35, 36],
        &[0, 4, 0, 3],
        &[0, 4, 0, 4],
    ];
    let mut wire = [7; 54];
    let mut rest = &mut wire[32..];
    for frame in frames {
        let (dest, next) = rest.split_at_mut(frame.len());
        dest.copy_from_slice(frame);
        rest = next;
    }
    let mut input = wire.as_slice();
    assert!(matches!(
        receive(&mut connection, &mut input, 17),
        Poll::Ready(Ok(Some(raw::Progress {
            consumed: 17,
            claim: None,
            frame: false
        })))
    ));
    assert!(matches!(
        receive(&mut connection, &mut input, usize::MAX),
        Poll::Ready(Ok(Some(raw::Progress { consumed: 15, claim: Some(peer), frame: false }))) if peer.0 == [7; 32]
    ));

    for (frame, read) in frames.into_iter().zip([12, 4, 6, 0]) {
        assert!(matches!(
            receive(&mut connection, &mut input, usize::MAX),
            Poll::Ready(Ok(Some(raw::Progress { consumed, claim: None, frame: true }))) if consumed == read
        ));
        assert_eq!(connection.frame(NOW)?, frame);
        let held = connection.poll_receive(STREAM, NOW, |_| Poll::Ready(Err(Error::Conflict)));
        assert!(matches!(
            held,
            Poll::Ready(Ok(Some(raw::Progress {
                consumed: 0,
                claim: None,
                frame: true
            })))
        ));
        assert_eq!(connection.release_frame()?, frame.len());
    }
    assert!(input.is_empty());
    assert_eq!(
        receive(&mut connection, &mut input, usize::MAX),
        Poll::Ready(Ok(None))
    );
    assert!(connection.finished());
    let slab = connection
        .recycle()
        .into_borrowed()
        .ok_or(Error::Conflict)?;
    assert_eq!(slab, &[0; 12]);

    let mut connection = raw::Connection::new(
        &instance,
        raw::ALPNS[0],
        NOW,
        slab,
        raw::Options {
            local: [3; 32],
            role: Role::Initiator { expected: [7; 32] },
            until: MonoInstant(10),
            max_frame: 12,
        },
    )?;
    let mut partial = &frames[1][..8];
    assert!(matches!(
        receive(&mut connection, &mut partial, usize::MAX),
        Poll::Ready(Ok(Some(raw::Progress {
            consumed: 8,
            claim: None,
            frame: false
        })))
    ));
    assert_eq!(
        receive(&mut connection, &mut partial, usize::MAX),
        Poll::Ready(Err(Error::Truncated))
    );
    Ok(())
}

#[test]
fn http3_with_caller_slabs() -> Result<(), Error> {
    let original = Instance::new();
    let [a, b, c, d, e] = &mut [[0; 64]; 5];
    let mut slots = [
        h3::Slot::new(a),
        h3::Slot::new(b),
        h3::Slot::new(c),
        h3::Slot::new(d),
        h3::Slot::new(e),
    ];
    http3_frames_and_original_leases(&original, h3::SlotLoan::Borrowed(&mut slots))
}

#[cfg(feature = "alloc")]
#[test]
fn http3_with_deferred_rows_and_bodies() -> Result<(), Error> {
    let original = Instance::new();
    let reservation = h3::SlotReservation::new(5, 64)?;
    http3_frames_and_original_leases(&original, h3::SlotLoan::Deferred(reservation))
}

fn http3_frames_and_original_leases<'id>(
    original: &'id Instance,
    loan: h3::SlotLoan<'id, '_, '_>,
) -> Result<(), Error> {
    let options = h3::Options {
        role: Role::Acceptor,
        until: MonoInstant(1000),
        limits: h3::Limits {
            max_body: 64,
            header_bytes: 4096,
            polls: 1,
        },
    };
    let loan_identity = |loan: &h3::SlotLoan<'_, '_, '_>| match loan {
        h3::SlotLoan::Borrowed(slots) => (slots.as_ptr().addr(), slots.len(), 0),
        #[cfg(feature = "alloc")]
        h3::SlotLoan::Deferred(reservation) => {
            (0, reservation.capacity(), reservation.body_capacity())
        }
    };
    let original_loan = loan_identity(&loan);
    let mut loan = Some(loan);
    let too_large = h3::Options {
        limits: h3::Limits {
            max_body: 65,
            ..options.limits
        },
        ..options
    };
    assert!(matches!(
        h3::Session::new_in(original, MonoInstant(1), b"h3", &mut loan, too_large),
        Err(Error::Capacity)
    ));
    assert_eq!(loan.as_ref().map(loan_identity), Some(original_loan));
    let mut h3 = h3::Session::new_in(original, MonoInstant(1), b"h3", &mut loan, options)?;
    let mut digits = [0; 20];
    let identity_headers =
        h3::request_headers(h3::Kind::IdentityPost, b"127.0.0.1:443", 32, &mut digits)?;
    let identity = h3.accept_request(
        0,
        identity_headers.as_slice(),
        MonoInstant(30),
        MonoInstant(2),
    )?;
    assert_eq!(h3.push_body(identity, &[7; 17], MonoInstant(3))?, 17);
    assert_eq!(h3.push_body(identity, &[7; 15], MonoInstant(4))?, 15);
    h3.finish_body(identity, MonoInstant(4))?;
    assert_eq!(h3.peer().map(|p| p.0), Some([7; 32]));
    assert!(h3.delivery(identity, MonoInstant(4))?.is_none());
    assert_eq!(h3.consume(identity)?, 32);
    assert_eq!(h3.start_response(identity, None, MonoInstant(5))?, 200);
    h3.release(identity)?;
    assert_eq!(h3.release(identity), Err(Error::Stale));
    let message = [0, 6, 0, 1, 42, 43];
    let mut length = [0; 20];
    let headers = h3::request_headers(h3::Kind::MessagePost, b"127.0.0.1:443", 6, &mut length)?;
    let stream = h3.accept_request(4, headers.as_slice(), MonoInstant(30), MonoInstant(6))?;
    h3.push_body(stream, &message[..2], MonoInstant(6))?;
    assert_eq!(
        h3.push_body(stream, &message, MonoInstant(6)),
        Err(Error::TooLarge)
    );
    let mut len = [0; 20];
    let get = h3::request_headers(h3::Kind::Get, b"127.0.0.1:443", 0, &mut len)?;
    let poll = h3.accept_request(8, get.as_slice(), MonoInstant(20), MonoInstant(7))?;
    assert_eq!(
        h3.accept_request(12, get.as_slice(), MonoInstant(20), MonoInstant(7)),
        Err(Error::Capacity),
        "the GET limit applies even when a row is still available"
    );
    for id in [12, 16, 20] {
        h3.accept_request(id, headers.as_slice(), MonoInstant(30), MonoInstant(7))?;
    }
    assert_eq!(
        h3.accept_request(24, headers.as_slice(), MonoInstant(30), MonoInstant(7)),
        Err(Error::Capacity),
        "concurrent POST and GET requests share the row limit"
    );
    h3.push_body(stream, &message[2..], MonoInstant(7))?;
    assert!(matches!(
        h3.delivery(stream, MonoInstant(7)),
        Err(Error::NotReady)
    ));
    h3.finish_body(stream, MonoInstant(8))?;
    assert_eq!(
        h3.delivery(stream, MonoInstant(8))?
            .ok_or(Error::NotReady)?
            .frame,
        message
    );
    h3.consume(stream)?;
    h3.start_response(stream, None, MonoInstant(8))?;
    h3.release(stream)?;
    assert_eq!(h3.push_body(poll, &[], MonoInstant(9))?, 0);
    h3.finish_body(poll, MonoInstant(9))?;
    h3.consume(poll)?;
    assert_eq!(h3.next_poll(MonoInstant(10))?, Some(poll));
    assert_eq!(
        h3.start_response(poll, None, MonoInstant(10)),
        Err(Error::NotReady)
    );
    assert_eq!(h3.start_response(poll, None, MonoInstant(20))?, 204);
    h3.release(poll)?;
    let successor = h3.accept_request(8, get.as_slice(), MonoInstant(40), MonoInstant(20))?;
    assert_eq!(h3.release(poll), Err(Error::Stale));
    h3.retire();
    assert!(matches!(h3.next_poll(MonoInstant(20)), Err(Error::Closed)));
    let returned = h3.recycle();
    assert_eq!(loan_identity(&returned), original_loan);
    let mut replacement = h3::Session::new_in(
        original,
        MonoInstant(21),
        b"h3",
        &mut Some(returned),
        options,
    )?;
    assert_eq!(replacement.release(successor), Err(Error::Stale));
    Ok(())
}

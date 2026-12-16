use super::*;
use gnunet_service_runtime::clock::SystemClock;
use gnunet_types::Bandwidth;
use gnunet_wire::official::transport_application::ValidateAddress;
use std::sync::Arc;

#[test]
fn refused_requests_preserve_input_errors_and_pending_state() -> Result<(), Error> {
    let source = EndpointSource::unix_with_clock("unused".into(), Arc::new(SystemClock));
    let limit = Duration::from_secs(60);
    let bounds = Bounds::after(source.clock().as_ref(), limit)?;
    let mut app = Application::new(source, 1, limit, limit)?;
    let peer = [17; 32];
    let pref = Preference::background(peer).with_bandwidth(Bandwidth::MAX);
    for result in [
        app.preference(peer, false, bounds),
        app.preference_request(Request::Suggest(pref), bounds),
        app.preference_request(Request::Cancel(pref), bounds),
        app.validate(peer, b"tcp-host:1", 2, bounds),
        app.hint(peer, b"tcp://host:1", bounds),
    ] {
        assert!(matches!(result, Err(Error::Protocol(Fault::WouldBlock))));
    }
    for invalid in [b"".as_slice(), b"tcp-\0host:1"] {
        assert!(matches!(
            app.validate(peer, invalid, 2, bounds),
            Err(Error::Protocol(Fault::InvalidInput))
        ));
    }
    assert!(!app.pending());
    assert_eq!(app.next, 0);
    let report = app.close();
    assert!(!report.submitted);
    assert_eq!(report.remaining, 0);
    Ok(())
}

#[test]
fn borrowed_validation_is_exact_and_transactional() -> Result<(), Fault> {
    let parts: &[&[u8]] = &[b"tcp", b"-", b"host:1"];
    let address = ValidationParts::new(parts)?;
    let mut output = [0x55; 64];
    let len = address.encoded_len();
    assert_eq!(
        address.encode(2, [4; 32], &mut output[..len - 1]),
        Err(Fault::Capacity)
    );
    assert_eq!(output, [0x55; 64]);
    assert_eq!(
        ValidationParts::new(parts)?.encode(2, [4; 32], &mut output)?,
        len
    );
    assert_eq!(
        ValidateAddress::decode(&output[..len])?,
        ValidateAddress {
            network: 2,
            peer: [4; 32],
            address: b"tcp-host:1",
        }
    );
    assert!(matches!(
        ValidationParts::new(&[b"tcp-", b"x\0"]),
        Err(Fault::InvalidInput)
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn only_a_valid_live_frame_consumes_the_single_slot() -> Result<(), Error> {
    use gnunet_service_runtime::{connection::Connection, framing::Framed, local::Stream};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    use std::future::poll_fn;
    use tokio::io::AsyncReadExt;
    runtime.block_on(async {
        let (client, mut server) = Stream::pair()?;
        let mut frames = Framed::new(Connection::from_unix(client), framing(1))?;
        let bounds = Bounds::after(&SystemClock, Duration::from_secs(60))?;
        let expired = bounds.tightened(bounds.expires(), tokio::time::Instant::now());
        let origin = Origin {
            epoch: 7,
            sequence: 11,
        };
        let pref = Preference {
            priority: 0x8000_0011,
            ..Preference::background([42; 32])
        }
        .with_bandwidth(Bandwidth::from_bytes_per_second(0x0102_0304));
        for request in [Request::Suggest(pref), Request::Cancel(pref)] {
            let submit = |frames: &mut Framed<Origin>, admission| {
                admit(
                    frames.send_queue(),
                    origin,
                    admission,
                    PREFERENCE_BYTES,
                    |out| request.encode(out),
                )
            };
            assert!(matches!(submit(&mut frames, expired), Err(Fault::Deadline)));
            assert_eq!(frames.queued_frames(), 0);
            let accepted = submit(&mut frames, bounds)?;
            assert_eq!(accepted.sequence, origin.sequence);
            assert!(!frames.capacity(PREFERENCE_BYTES, Class::Ordinary));
            for written in 1..=PREFERENCE_BYTES {
                let progress = poll_fn(|cx| frames.poll_write(cx)).await?;
                assert_eq!(progress.origin.epoch, origin.epoch);
                assert_eq!(progress.origin.sequence, origin.sequence);
                assert_eq!(progress.bytes, 1);
                assert_eq!(progress.complete, written == PREFERENCE_BYTES);
            }
            let mut bytes = [0; PREFERENCE_BYTES];
            server.read_exact(&mut bytes).await?;
            assert_eq!(Request::decode(&bytes)?, request);
            assert_eq!(frames.queued_frames(), 0);
        }
        Ok(())
    })
}

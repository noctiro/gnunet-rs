use super::{Data, Error, FrameBuffer, Operation, ReplyKind, Request, prepare};
use gnunet_wire::official::{HEADER_LEN, MessageHeader, MessageType};

fn encoded(request: Request<'_>, headroom: usize) -> Result<FrameBuffer, Error> {
    let mut frame = FrameBuffer::zeroed(request.encoded_len()?, headroom)?;
    request.encode(frame.bytes_mut())?;
    Ok(frame)
}

#[cfg(unix)]
#[test]
fn socket_hands_small_values_to_the_worker_in_place() -> Result<(), Box<dyn std::error::Error>> {
    use gnunet_service_runtime::connection::Connection;
    use std::{
        future::poll_fn,
        task::{Context, Waker},
    };
    use tokio::{io::AsyncWriteExt, net::UnixStream};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (mut client, server) = UnixStream::pair()?;
        let mut framed = super::Framed::with_receive_storage(
            Connection::from_unix(server),
            crate::server::Limits::default().framing(),
            super::STORAGE,
        )?;
        let data = Data {
            reservation: 0,
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            uid: 0,
            expiration: super::AbsoluteTime::from_micros(1),
            key: &[7; 64],
            value: &[0x73; 1024],
        };
        let mut previous = None;
        for request in [
            Request::Put(data),
            Request::Remove {
                key: data.key,
                value: data.value,
            },
        ] {
            client.write_all(&encoded(request, 0)?).await?;
            while framed.frame().is_none() {
                poll_fn(|cx| framed.poll_read(cx)).await?;
            }
            let original = framed.frame().ok_or(Error::NotReady)?[super::DATA_LEN..].as_ptr();
            let received = super::receive(&mut framed)??;
            assert!(framed.frame().is_none());
            assert_eq!(received.borrow(), request);
            let value = match received.borrow() {
                Request::Put(data) => data.value,
                Request::Remove { value, .. } => value,
                _ => return Err(Error::InvalidInput.into()),
            };
            assert_eq!(value.as_ptr(), original);
            if let Some(previous) = previous {
                assert_eq!(original, previous);
            }
            previous = Some(original);
            let payload = received.into_value().ok_or(Error::NotReady)?;
            assert_eq!(payload.retained_bytes(), super::DATA_LEN + payload.len());
            framed.recycle_payload(payload);
            assert!(
                framed
                    .poll_read(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
        }
        Ok(())
    })
}

#[test]
fn remove_keeps_only_the_value_when_backing_cannot_move() -> Result<(), Error> {
    let key = [0x7c; 64];
    let value = &[0, 0x7f, 0x80, 0xff];
    let request = Request::Remove { key: &key, value };
    let cached = encoded(request, 0)?;
    let mut large_backing = encoded(request, 4096)?;
    for input in [cached.bytes().into(), large_backing.input()] {
        let received = prepare(input, |reply| {
            assert!(matches!(reply, ReplyKind::Status));
            Ok(())
        })??;
        assert_eq!(received.borrow(), request);
        let Operation::Remove { value, .. } = received.operation else {
            return Err(Error::InvalidInput);
        };
        assert_eq!(value.retained_bytes(), value.len());
    }
    assert_eq!(Request::decode(large_backing.bytes())?, request);
    Ok(())
}

#[test]
fn empty_and_fixed_requests_keep_no_heap_backing() -> Result<(), Error> {
    let key = [0x81; 64];
    let request = Request::Remove {
        key: &key,
        value: &[],
    };
    let mut original = encoded(request, 0)?;
    let received = prepare(original.input(), |_| Ok(()))??;
    assert_eq!(received.borrow(), request);
    let Operation::Remove { value, .. } = received.operation else {
        return Err(Error::InvalidInput);
    };
    assert_eq!(value.retained_bytes(), 0);
    assert!(!original.is_empty(), "empty values do not move the frame");

    let get = Request::Get {
        key: Some(&key),
        kind: 2,
        next_uid: 42,
        random: true,
    };
    let drop = Request::Drop;
    for (request, query) in [(get, true), (drop, false)] {
        let mut original = encoded(request, 0)?;
        let received = prepare(original.input(), |reply| {
            assert_eq!(matches!(reply, ReplyKind::Query), query);
            assert_eq!(matches!(reply, ReplyKind::None), !query);
            Ok(())
        })??;
        original.bytes_mut().fill(0);
        assert_eq!(received.borrow(), request);
    }
    Ok(())
}

#[test]
fn malformed_frames_preserve_the_decode_error_without_admitting_a_reply() -> Result<(), Error> {
    let key = [0; 64];
    let mut put = encoded(
        Request::Put(Data {
            reservation: 0,
            kind: 1,
            priority: 0,
            anonymity: 0,
            replication: 0,
            uid: 0,
            expiration: super::AbsoluteTime::from_micros(1),
            key: &key,
            value: &[1, 2, 3],
        }),
        0,
    )?;
    put[8..12].copy_from_slice(&2_u32.to_be_bytes());
    let mut unknown = [0; HEADER_LEN];
    MessageHeader::from_total_size(MessageType::new(u16::MAX), HEADER_LEN)?.encode(&mut unknown)?;
    for bytes in [put.bytes(), &unknown] {
        let expected = Request::decode(bytes);
        assert!(matches!(expected, Err(Error::InvalidInput)));
        let received = prepare(bytes.into(), |_| Err(Error::Conflict))?;
        assert!(matches!(received, Err(Error::InvalidInput)));
    }
    Ok(())
}

#[test]
fn reply_capacity_refusal_does_not_detach_the_input() -> Result<(), Error> {
    let key = [0x21; 64];
    let request = Request::Remove {
        key: &key,
        value: &[0x55; 4096],
    };
    let mut original = encoded(request, 0)?;
    let address = original.bytes().as_ptr();
    assert!(matches!(
        prepare(original.input(), |_| Err(Error::WouldBlock)),
        Err(Error::WouldBlock)
    ));
    assert_eq!(original.bytes().as_ptr(), address);
    assert_eq!(Request::decode(original.bytes())?, request);
    Ok(())
}

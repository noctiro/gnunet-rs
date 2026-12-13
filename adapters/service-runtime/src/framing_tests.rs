//! Actual original-socket, token, storage and resource-boundary regressions.
use super::transmit::{DRAIN_REUSE_BYTES, IDLE_REUSE_BYTES};
use super::*;
use std::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroize;
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
fn limits(accounting: Accounting, slice: usize, bytes: usize, frames: usize) -> Limits {
    Limits {
        frame_bytes: 65535,
        ordinary: Budget { frames, bytes },
        reserved: Budget::default(),
        accounting,
        io_slice_bytes: slice,
    }
}
async fn pair() -> io::Result<(Connection, tokio::net::TcpStream)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let (client, server) = tokio::join!(
        tokio::net::TcpStream::connect(listener.local_addr()?),
        listener.accept(),
    );
    let client = client?;
    let (server, _) = server?;
    client.set_nodelay(true)?;
    server.set_nodelay(true)?;
    Ok((Connection::from_tcp(server), client))
}
fn frame(value: u8) -> Vec<u8> {
    vec![0, 8, 0, 99, value, value, value, value]
}

#[test]
fn single_frame_limits_reject_invalid_extents_without_clamping() {
    for (bytes, slice) in [(HEADER_LEN - 1, 1), (MAX_MESSAGE_SIZE + 1, 1), (8, 0)] {
        assert_eq!(
            Limits::single_frame(bytes, slice).validate(),
            Err(Error::Capacity)
        );
    }
    assert!(Limits::single_frame(HEADER_LEN, 1).validate().is_ok());
    assert!(
        Limits::single_frame(MAX_MESSAGE_SIZE, usize::MAX)
            .validate()
            .is_ok()
    );
}

#[tokio::test]
async fn single_frame_retains_credit_until_the_last_byte() -> Result<(), Box<dyn std::error::Error>>
{
    let (connection, mut peer) = pair().await?;
    let mut stream = Framed::new(connection, Limits::single_frame(16, 3))?;
    let message = frame(7);
    stream.enqueue_copy(&message, 1u8, Class::Ordinary)?;
    while stream.remaining_bytes() != 0 {
        assert_eq!(stream.charged_bytes(), message.len());
        for class in [Class::Ordinary, Class::Reserved] {
            assert_eq!(
                stream.enqueue_copy(&message, 2, class),
                Err(Error::WouldBlock)
            );
        }
        let progress = poll_fn(|cx| stream.poll_write(cx)).await?;
        assert!((1..=3).contains(&progress.bytes));
    }
    assert_eq!(stream.charged_bytes(), 0);
    assert!(stream.capacity(16, Class::Ordinary));
    assert!(!stream.capacity(17, Class::Reserved));
    let mut received = [0; 8];
    peer.read_exact(&mut received).await?;
    assert_eq!(received.as_slice(), message);
    Ok(())
}

#[tokio::test]
async fn connection_forwards_vectored_writes() -> io::Result<()> {
    let (mut connection, mut peer) = pair().await?;
    assert!(connection.is_write_vectored());
    let mut parts = [io::IoSlice::new(b"head"), io::IoSlice::new(b"body")];
    let mut pending = &mut parts[..];
    while !pending.is_empty() {
        let written = connection.write_vectored(pending).await?;
        if written == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        io::IoSlice::advance_slices(&mut pending, written);
    }
    let mut bytes = [0; 8];
    peer.read_exact(&mut bytes).await?;
    assert_eq!(&bytes, b"headbody");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn stale_write_readiness_preserves_batch_and_waits_for_socket()
-> Result<(), Box<dyn std::error::Error>> {
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
        time::Duration,
    };

    #[derive(Default)]
    struct WakeFlag {
        woken: AtomicBool,
        notified: tokio::sync::Notify,
    }
    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.woken.store(true, Ordering::Relaxed);
            self.notified.notify_one();
        }
    }

    let (source, mut peer) = tokio::net::UnixStream::pair()?;
    let connection = Connection::from_unix(source);
    let socket = socket2::SockRef::from(&connection);
    let filler = [0; 4096];
    socket.set_send_buffer_size(filler.len())?;
    poll_fn(|cx| connection.poll_write_ready(cx)).await?;
    let mut filled = 0;
    // Fill the original socket without clearing Tokio's cached readiness.
    loop {
        match socket.send(&filler) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            result => {
                let bytes = result?;
                assert_ne!(bytes, 0);
                filled += bytes;
            }
        }
        assert!((1..=filler.len() * 64).contains(&filled));
    }
    assert_ne!(filled, 0);

    let mut framed = Framed::new(connection, limits(Accounting::Retained, 16, 16, 2))?;
    framed.enqueue_copy(&frame(1), (), Class::Ordinary)?;
    framed.enqueue_copy(&frame(2), (), Class::Ordinary)?;
    let flag = Arc::new(WakeFlag::default());
    let waker = Waker::from(flag.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(framed.poll_write_untracked_batch(&mut cx).is_pending());
    assert!(!flag.woken.load(Ordering::Relaxed));
    assert_eq!(framed.queued_frames(), 2);

    tokio::time::timeout(Duration::from_secs(2), async {
        peer.read_exact(&mut vec![0; filled]).await?;
        flag.notified.notified().await;
        let mut output = Vec::new();
        while framed.queued_frames() > 0 {
            let progress = poll_fn(|cx| framed.poll_write_untracked_batch(cx)).await?;
            let start = output.len();
            output.resize(start + progress.bytes, 0);
            peer.read_exact(&mut output[start..]).await?;
        }
        assert_eq!(output, [frame(1), frame(2)].concat());
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

#[test]
fn staged_frames_compact_oversized_storage_and_preserve_refused_owners()
-> Result<(), Box<dyn std::error::Error>> {
    const OVERSIZE: usize = 128;
    let bytes = frame(0x73);
    let mut config = limits(Accounting::Retained, 8, 3 * bytes.len(), 4);
    config.frame_bytes = 32;
    let (send, receive) = config.checked(config.frame_bytes)?;
    let mut staged = StagedFrames::new(send, receive);
    let mut queue = staged.send_queue();
    for origin in [1, 2, 3] {
        queue.enqueue_copy(&bytes, origin, Class::Ordinary)?;
    }

    let oversized = || {
        let mut storage = Vec::with_capacity(OVERSIZE);
        storage.extend_from_slice(&bytes);
        OwnedFrame::new(storage)
    };
    let owned = oversized();
    let ptr = owned.as_ptr();
    let allocation = owned.retained_bytes();
    let Err(rejected) = queue.enqueue_owned(owned, 4, Class::Ordinary) else {
        return Err("owned admission bypassed wire credit".into());
    };
    let (owned, owned_origin) = rejected.value;
    assert_eq!(rejected.reason, Error::WouldBlock);
    assert_eq!(owned_origin, 4);
    assert_eq!(owned.as_ptr(), ptr);
    assert_eq!(owned.retained_bytes(), allocation);
    assert_eq!(owned.bytes(), bytes);

    let shared = SharedFrame::try_new(oversized()).map_err(|r| r.reason)?;
    let storage = FrameStorage::Shared(shared.clone());
    let Err(rejected) = queue.enqueue_frame(storage, 5, Class::Ordinary) else {
        return Err("shared admission bypassed wire credit".into());
    };
    let (storage, shared_origin) = rejected.value;
    assert_eq!(rejected.reason, Error::WouldBlock);
    assert_eq!(shared_origin, 5);
    assert!(matches!(&storage, FrameStorage::Shared(frame) if frame.ptr_eq(&shared)));

    let mut source = vec![0; OVERSIZE];
    let (prefix, suffix) = bytes.split_at(HEADER_LEN);
    let start = source.len() - suffix.len();
    source[start..].copy_from_slice(suffix);
    let shared = SharedFrame::try_new(OwnedFrame::new(source)).map_err(|r| r.reason)?;
    let tail = shared.tail(start).ok_or("missing shared suffix")?;
    let ptr = tail.bytes().as_ptr();
    let allocation = tail.retained_bytes();
    let parts = PrefixedFrame::copy_prefix(prefix, tail)?;
    let Err(rejected) = queue.enqueue_parts(parts, 6, Class::Ordinary) else {
        return Err("prepared parts bypassed wire credit".into());
    };
    let (parts, parts_origin) = rejected.value;
    assert_eq!(rejected.reason, Error::WouldBlock);
    assert_eq!(parts_origin, 6);
    assert_eq!(parts.slices()[1].as_ptr(), ptr);
    assert_eq!(parts.retained_bytes(), prefix.len() + allocation);
    assert_eq!(parts.slices()[1], suffix);

    assert_eq!(queue.remove_unwritten_by_origin(|_| true, |_, _| {}), 3);
    queue
        .enqueue_owned(owned, owned_origin, Class::Ordinary)
        .map_err(|r| r.reason)?;
    queue
        .enqueue_frame(storage, shared_origin, Class::Ordinary)
        .map_err(|r| r.reason)?;
    queue
        .enqueue_parts(parts, parts_origin, Class::Ordinary)
        .map_err(|r| r.reason)?;
    assert!(queue.transmit().body_storage().0 <= config.ordinary.bytes + config.frame_bytes);
    let mut removed = Vec::new();
    assert_eq!(
        queue.remove_unwritten(
            |_, visible| visible == bytes,
            |origin, len| removed.push((origin, len)),
        ),
        3
    );
    assert_eq!(
        removed,
        [(4, bytes.len()), (5, bytes.len()), (6, bytes.len())]
    );
    let oversized_split = [
        0, 20, 0, 99, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let (prefix, suffix) = oversized_split.split_at(HEADER_LEN);
    let mut backing = Vec::with_capacity(OVERSIZE);
    backing.extend_from_slice(suffix);
    let prefix = OwnedFrame::copy_from(prefix)?;
    queue
        .enqueue_owned_parts(prefix, OwnedFrame::new(backing).into(), 7, Class::Ordinary)
        .map_err(|r| r.reason)?;
    assert_eq!(queue.transmit().body_storage(), (oversized_split.len(), 0));
    assert_eq!(
        queue.transmit().queued_parts().next(),
        Some((oversized_split.as_slice(), &[][..]))
    );
    Ok(())
}

#[tokio::test]
async fn owned_parts_keep_both_allocations_through_refusal_and_partial_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let (connection, mut peer) = pair().await?;
    let expected = [0, 13, 0, 99, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let (prefix, payload) = expected.split_at(6);
    let prefix = OwnedFrame::copy_from(prefix)?;
    let mut backing = Vec::with_capacity(16);
    backing.extend_from_slice(payload);
    let payload = OwnedFrame::new(backing);
    let pointers = (prefix.as_ptr(), payload.as_ptr());
    let retained = prefix.retained_bytes() + payload.retained_bytes();
    let mut io = Framed::new(
        connection,
        limits(Accounting::Retained, 4, expected.len(), 1),
    )?;
    io.enqueue_copy(&frame(1), 1, Class::Ordinary)?;
    let Err(rejected) =
        io.send_queue()
            .enqueue_owned_parts(prefix, payload.into(), 2, Class::Ordinary)
    else {
        return Err("owned parts bypassed wire credit".into());
    };
    let ((prefix, payload), origin) = rejected.value;
    assert_eq!(rejected.reason, Error::WouldBlock);
    assert_eq!(origin, 2);
    assert_eq!((prefix.as_ptr(), payload.as_ptr()), pointers);
    assert_eq!(
        io.send_queue()
            .remove_unwritten_by_origin(|_| true, |_, _| {}),
        1
    );

    io.send_queue()
        .enqueue_owned_parts(prefix, payload, origin, Class::Ordinary)
        .map_err(|r| r.reason)?;
    let (first, second) = io.tx.queued_parts().next().ok_or("missing split frame")?;
    assert_eq!((first.as_ptr(), second.as_ptr()), pointers);
    assert_eq!(io.tx.body_storage(), (retained, retained - expected.len()));
    for (bytes, complete) in [(4, false), (4, false), (4, false), (1, true)] {
        assert_eq!(
            poll_fn(|cx| io.poll_write(cx)).await?,
            WriteProgress {
                origin,
                bytes,
                complete
            }
        );
    }
    assert_eq!(io.tx.body_storage(), (0, 0));
    let mut wire = [0; 13];
    peer.read_exact(&mut wire).await?;
    assert_eq!(wire, expected);
    Ok(())
}

#[test]
fn borrowed_prefix_and_shared_parts_compact_an_oversized_tail()
-> Result<(), Box<dyn std::error::Error>> {
    let bytes = frame(0x74);
    let mut config = limits(Accounting::Retained, 8, 16, 2);
    config.frame_bytes = 32;
    let (send, receive) = config.checked(config.frame_bytes)?;
    let mut staged = StagedFrames::new(send, receive);
    let (prefix, suffix) = bytes.split_at(HEADER_LEN);
    let start = config.frame_bytes + 1;
    let mut backing = vec![0; start + suffix.len()];
    backing[start..].copy_from_slice(suffix);
    let shared = SharedFrame::try_new(OwnedFrame::new(backing)).map_err(|r| r.reason)?;
    let tail = shared.tail(start).ok_or("missing shared suffix")?;
    let shared_prefix =
        SharedFrame::try_new(OwnedFrame::copy_from(prefix)?).map_err(|r| r.reason)?;
    let mut queue = staged.send_queue();
    queue.enqueue_prefixed(prefix, tail.clone(), 1, Class::Ordinary)?;
    queue.enqueue_shared_parts(&shared_prefix, tail.clone(), 2, Class::Ordinary)?;
    assert_eq!(tail.bytes(), suffix);
    assert!(queue.transmit().body_storage().0 <= config.ordinary.bytes + config.frame_bytes);

    let mut removed = Vec::new();
    assert_eq!(
        queue.remove_unwritten(
            |_, visible| visible == bytes,
            |origin, len| removed.push((origin, len)),
        ),
        2
    );
    assert_eq!(removed, [(1, bytes.len()), (2, bytes.len())]);
    assert_eq!(staged.queued_frames(), 0);
    Ok(())
}

#[test]
fn outgoing_frames_can_exceed_the_receive_limit() -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let original = frame(0x73);
        let mut io = Framed::with_receive_limit(
            connection,
            limits(Accounting::Retained, original.len(), original.len(), 1),
            HEADER_LEN,
            ReceiveStorage::Reuse,
        )?;
        assert_eq!(io.storage_commitment_bytes()?, HEADER_LEN);
        io.enqueue_owned(OwnedFrame::copy_from(&original)?, (), Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        while !poll_fn(|cx| io.poll_write(cx)).await?.complete {}
        let mut delivered = [0; 8];
        peer.read_exact(&mut delivered).await?;
        assert_eq!(delivered.as_slice(), original);

        // Reject the declared incoming size on the header alone.
        let before = io.retained_storage_bytes()?;
        peer.write_all(&original[..HEADER_LEN]).await?;
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), rx(&mut io))
            .await?
            .err()
            .ok_or("oversized frame was accepted")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(io.retained_storage_bytes()?, before);

        // The limit is part of the owner configuration even after its reader
        // closes. Replacement must not use the larger outgoing frame limit.
        io.retire();
        let (connection, mut peer) = pair().await?;
        let mut rebound = io.retire_for_replacement().bind(connection);
        assert_eq!(rebound.storage_commitment_bytes()?, HEADER_LEN);
        peer.write_all(&original[..HEADER_LEN]).await?;
        let error = tokio::time::timeout(std::time::Duration::from_secs(2), rx(&mut rebound))
            .await?
            .err()
            .ok_or("replacement widened the receive limit")?;
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        Ok(())
    })
}

#[test]
fn prefixed_output_preserves_wire_order_and_only_cancels_unwritten_origins()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Remaining, 4, 26, 2))?;
        let prefix = [0, 13, 0, 99, 1, 2];
        let source =
            SharedFrame::try_new(OwnedFrame::copy_from(&[0xa5, 0xff, 3, 4, 5, 6, 7, 8, 9])?)
                .map_err(|rejected| rejected.reason)?;
        let suffix = source.tail(2).ok_or("missing shared suffix")?;
        let charge = source.retained_bytes();
        drop(source);

        let mut invalid = prefix;
        invalid[1] += 1;
        assert_eq!(
            io.enqueue_copy(&invalid, 3, Class::Ordinary),
            Err(Error::Truncated)
        );
        let malformed = OwnedFrame::copy_from(&invalid)?;
        let original = malformed.as_ptr();
        let Err(rejected) = io.enqueue_owned(malformed, 3, Class::Ordinary) else {
            return Err("malformed frame was admitted".into());
        };
        assert_eq!(rejected.reason, Error::Truncated);
        assert_eq!(rejected.value.0.as_ptr(), original);
        assert_eq!(rejected.value.1, 3);
        assert_eq!(
            io.send_queue()
                .enqueue_prefixed(&invalid, suffix.clone(), 3, Class::Ordinary),
            Err(Error::Truncated)
        );
        assert_eq!(io.charged_bytes(), 0);
        assert_eq!(io.retained_storage_bytes()?, 0);

        let shared_prefix = SharedFrame::try_new(OwnedFrame::copy_from(&prefix)?)
            .map_err(|rejected| rejected.reason)?;
        for origin in [1, 2] {
            io.send_queue().enqueue_shared_parts(
                &shared_prefix,
                suffix.clone(),
                origin,
                Class::Ordinary,
            )?;
        }
        for (queued_prefix, queued_suffix) in io.tx.queued_parts() {
            assert_eq!(queued_prefix.as_ptr(), shared_prefix.bytes().as_ptr());
            assert_eq!(queued_suffix.as_ptr(), suffix.bytes().as_ptr());
        }
        assert_eq!(io.charged_bytes(), 26);
        let retained = io.retained_storage_bytes()?;
        assert_eq!(io.front_origin(), Some(1));
        let first = poll_fn(|cx| io.poll_write(cx)).await?;
        assert_eq!(
            first,
            WriteProgress {
                origin: 1,
                bytes: 4,
                complete: false
            }
        );

        let mut removed = Vec::new();
        assert_eq!(io.remove_unwritten(|_, _| true, |_, _| {}), 0);
        assert_eq!(
            io.send_queue()
                .remove_unwritten_by_origin(|_| true, |id, n| removed.push((id, n))),
            1
        );
        assert_eq!(removed, vec![(2, 13)]);
        assert_eq!(io.front_origin(), Some(1));
        assert_eq!(io.charged_bytes(), 9);
        assert_eq!(
            retained - io.retained_storage_bytes()?,
            shared_prefix.retained_bytes() + charge
        );
        for (bytes, complete) in [(4, false), (4, false), (1, true)] {
            assert_eq!(
                poll_fn(|cx| io.poll_write(cx)).await?,
                WriteProgress {
                    origin: 1,
                    bytes,
                    complete
                }
            );
        }
        assert_eq!(io.queued_frames(), 0);
        assert_eq!(io.front_origin(), None);
        assert_eq!(io.charged_bytes(), 0);
        let mut wire = [0; 13];
        peer.read_exact(&mut wire).await?;
        assert_eq!(&wire[..prefix.len()], prefix);
        assert_eq!(&wire[prefix.len()..], suffix.bytes());
        Ok(())
    })
}

#[tokio::test]
async fn copied_short_prefix_reuses_cancelled_storage_and_preserves_the_shared_suffix()
-> Result<(), Box<dyn std::error::Error>> {
    let (connection, mut peer) = pair().await?;
    let mut io = Framed::new(connection, limits(Accounting::Retained, 10, 48, 2))?;
    let prefix = [0, 24, 0, 99, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let source = SharedFrame::try_new(OwnedFrame::copy_from(&[
        0xa5, 0xff, 0x13, 0x27, 0x63, 0x17, 1, 2, 3, 4, 5, 6, 7, 8,
    ])?)
    .map_err(|rejected| rejected.reason)?;
    let suffix = source.tail(6).ok_or("missing shared suffix")?;
    let charge = suffix.retained_bytes();
    let spare = charge - suffix.bytes().len();
    for origin in [1, 2] {
        io.send_queue()
            .enqueue_prefixed(&prefix, suffix.clone(), origin, Class::Ordinary)?;
    }
    assert_eq!(io.tx.body_storage().0, 2 * charge);
    assert_eq!(io.tx.body_storage().1, 2 * spare);
    let (queued_prefix, queued_suffix) = io
        .tx
        .queued_parts()
        .next_back()
        .ok_or("missing second frame")?;
    assert_eq!(queued_prefix, prefix);
    assert_eq!(queued_suffix.as_ptr(), suffix.bytes().as_ptr());
    let cancelled_storage = queued_prefix.as_ptr();

    assert_eq!(
        poll_fn(|cx| io.poll_write(cx)).await?,
        WriteProgress {
            origin: 1,
            bytes: 10,
            complete: false,
        },
    );
    let mut removed = None;
    assert_eq!(
        io.send_queue()
            .remove_unwritten_by_origin(|_| true, |origin, n| removed = Some((origin, n))),
        1,
    );
    assert_eq!(removed, Some((2, 24)));
    assert_eq!(io.tx.body_storage().0, charge);
    assert_eq!(io.tx.body_storage().1, spare);

    let mut replacement = prefix;
    replacement[15] = 0x21;
    io.send_queue()
        .enqueue_prefixed(&replacement, suffix.clone(), 3, Class::Ordinary)?;
    let (queued_prefix, queued_suffix) = io
        .tx
        .queued_parts()
        .next_back()
        .ok_or("missing replacement frame")?;
    assert_eq!(queued_prefix.as_ptr(), cancelled_storage);
    assert_eq!(queued_suffix.as_ptr(), suffix.bytes().as_ptr());

    while io.queued_frames() != 0 {
        poll_fn(|cx| io.poll_write(cx)).await?;
    }
    let mut wire = [0; 48];
    peer.read_exact(&mut wire).await?;
    assert_eq!(&wire[..16], prefix.as_slice());
    assert_eq!(&wire[16..24], suffix.bytes());
    assert_eq!(&wire[24..40], replacement.as_slice());
    assert_eq!(&wire[40..], suffix.bytes());
    assert_eq!(io.tx.body_storage().0, 0);
    assert_eq!(io.tx.body_storage().1, 0);
    Ok(())
}

#[test]
fn sharing_a_started_frame_preserves_its_allocation_and_both_write_cursors()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (first, mut first_peer) = pair().await?;
        let (second, mut second_peer) = pair().await?;
        let limits = limits(Accounting::Retained, 1, 8, 2);
        let mut first = Framed::new(first, limits)?;
        let mut second = Framed::new(second, limits)?;
        let original = frame(0x73);
        let mut body = Vec::with_capacity(128);
        body.extend_from_slice(&original);
        let allocation = body.as_ptr();
        let body_capacity = body.capacity();
        first
            .enqueue_owned(OwnedFrame::new(body), 1, Class::Ordinary)
            .map_err(|r| r.reason)?;
        let started = poll_fn(|cx| first.poll_write(cx)).await?;
        assert_eq!(started.origin, 1);
        assert_eq!(started.bytes, 1);
        assert!(!started.complete);

        let (prefix, suffix) = original.split_at(4);
        assert!(first.try_share_front(prefix, &frame(0x74)[4..])?.is_none());
        let mut different_prefix = [0; 4];
        different_prefix.copy_from_slice(prefix);
        different_prefix[3] ^= 1;
        assert!(first.try_share_front(&different_prefix, suffix)?.is_none());
        let shared = first
            .try_share_front(prefix, suffix)?
            .ok_or("started frame did not share its original bytes")?;
        assert_eq!(first.remaining_bytes(), original.len() - 1);
        second
            .enqueue_frame(shared.clone().into(), 2, Class::Ordinary)
            .map_err(|r| r.reason)?;
        assert_eq!(first.charged_bytes(), original.len());
        assert_eq!(second.charged_bytes(), original.len());
        assert!(first.retained_storage_bytes()? >= body_capacity);
        assert_eq!(
            first.retained_storage_bytes()?,
            second.retained_storage_bytes()?
        );
        let rejected = match second.enqueue_frame(shared.into(), 3, Class::Ordinary) {
            Err(rejected) => rejected,
            Ok(()) => return Err("shared frame bypassed the queue budget".into()),
        };
        assert_eq!(rejected.reason, Error::WouldBlock);
        assert_eq!(rejected.value.1, 3);
        assert_eq!(rejected.value.0.as_ptr(), allocation);
        drop(rejected);

        let resumed = poll_fn(|cx| first.poll_write(cx)).await?;
        assert_eq!(resumed.origin, 1);
        assert_eq!(resumed.bytes, 1);
        assert!(!resumed.complete);
        first.retire();
        let mut first_bytes = Vec::new();
        first_peer.read_to_end(&mut first_bytes).await?;
        assert_eq!(first_bytes, original[..2]);
        assert_eq!(first.retained_storage_bytes()?, 0);

        for index in 0..original.len() {
            let progress = poll_fn(|cx| second.poll_write(cx)).await?;
            assert_eq!(progress.origin, 2);
            assert_eq!(progress.bytes, 1);
            assert_eq!(progress.complete, index + 1 == original.len());
        }
        let mut second_bytes = [0; 8];
        second_peer.read_exact(&mut second_bytes).await?;
        assert_eq!(second_bytes.as_slice(), original);
        assert_eq!(second.charged_bytes(), 0);
        Ok(())
    })
}
async fn rx<Origin: Copy>(io: &mut Framed<Origin>) -> io::Result<()> {
    loop {
        match poll_fn(|cx| io.poll_read(cx)).await? {
            ReadStep::Progress { complete: true, .. } => return Ok(()),
            ReadStep::Progress { .. } => {}
            ReadStep::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}
#[derive(Debug)]
struct Brand(u8);
#[derive(Clone, Copy, Debug)]
struct Origin<'a> {
    brand: &'a Brand,
    id: u8,
}
impl PartialEq for Origin<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.brand, other.brand) && self.id == other.id
    }
}
impl Eq for Origin<'_> {}
#[test]
fn actual_positive_writes_keep_foreign_brand_distinct_and_remove_only_unstarted_originals()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let a = Brand(1);
        let b = Brand(1);
        assert_eq!(a.0, b.0);
        let first = Origin { brand: &a, id: 1 };
        let removed = Origin { brand: &a, id: 2 };
        let next = Origin { brand: &b, id: 1 };
        assert_ne!(first, next);
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 1, 32, 4))?;
        let one = frame(11);
        let two = frame(22);
        let mut with_spare = Vec::with_capacity(128);
        with_spare.extend_from_slice(&one);
        let capacity = with_spare.capacity();
        io.enqueue_owned(OwnedFrame::new(with_spare), first, Class::Ordinary)
            .map_err(|r| r.reason)?;
        let only_first = io.retained_storage_bytes()?;
        let removed_frame = OwnedFrame::copy_from(&frame(33))?;
        let removed_capacity = removed_frame.retained_bytes();
        io.enqueue_owned(removed_frame, removed, Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        let both = io.retained_storage_bytes()?;
        assert!(both >= only_first + removed_capacity);
        let progress = poll_fn(|cx| io.poll_write(cx)).await?;
        assert_eq!(
            progress,
            WriteProgress {
                origin: first,
                bytes: 1,
                complete: false
            }
        );
        assert_eq!(io.retained_storage_bytes()?, both);
        let mut prefix = [0; 1];
        peer.read_exact(&mut prefix).await?;
        let mut cancelled = Vec::new();
        assert_eq!(
            io.remove_unwritten(|_, _| true, |origin, n| cancelled.push((origin, n))),
            1
        );
        assert_eq!(cancelled, vec![(removed, 8)]);
        let only_first = io.retained_storage_bytes()?;
        assert_eq!(only_first, both - removed_capacity);
        let next_frame = OwnedFrame::copy_from(&two)?;
        let next_capacity = next_frame.retained_bytes();
        io.enqueue_owned(next_frame, next, Class::Ordinary)
            .map_err(|r| r.reason)?;
        let table = io.retained_storage_bytes()? - capacity - next_capacity;
        let mut counts = [1usize, 0];
        let mut completions = [0usize, 0];
        for _ in 0..15 {
            let p = poll_fn(|cx| io.poll_write(cx)).await?;
            let index = if p.origin == first {
                0
            } else {
                assert_eq!(p.origin, next);
                1
            };
            counts[index] += p.bytes;
            if p.complete {
                completions[index] += 1;
            }
        }
        assert_eq!(counts, [8, 8]);
        assert_eq!(completions, [1, 1]);
        assert_eq!(io.remaining_bytes(), 0);
        assert_eq!(io.retained_storage_bytes()?, table);
        let mut tail = [0; 15];
        peer.read_exact(&mut tail).await?;
        let mut actual = prefix.to_vec();
        actual.extend(tail);
        let mut expected = one;
        expected.extend(two);
        assert_eq!(actual, expected);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(5),
                poll_fn(|cx| io.poll_write(cx))
            )
            .await
            .is_err()
        );
        Ok(())
    })
}
#[test]
fn exact_wire_accounting_and_extra_budget_never_replace_original_admission()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        for mode in [Accounting::Retained, Accounting::Remaining] {
            let (connection, mut peer) = pair().await?;
            let mut io = Framed::new(connection, limits(mode, 1, 8, 4))?;
            io.enqueue_copy(&frame(7), 1u8, Class::Ordinary)?;
            for _ in 0..4 {
                let p = poll_fn(|cx| io.poll_write(cx)).await?;
                assert_eq!(p.bytes, 1);
                assert!(!p.complete);
            }
            let mut prefix = [0; 4];
            peer.read_exact(&mut prefix).await?;
            assert_eq!(io.remaining_bytes(), 4);
            assert_eq!(
                io.capacity(4, Class::Ordinary),
                mode == Accounting::Remaining
            );
            if mode == Accounting::Remaining {
                io.enqueue_copy(&[0, 4, 0, 100], 2, Class::Ordinary)?;
            } else {
                assert_eq!(
                    io.enqueue_copy(&[0, 4, 0, 100], 2, Class::Ordinary),
                    Err(Error::WouldBlock)
                );
            }
        }
        let (connection, _peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 8, 8, 1))?;
        let entry_bytes = FrameTx::<u8>::entry_size();
        io.reserve(8, Class::Ordinary)?;
        assert_eq!(io.retained_storage_bytes()?, entry_bytes);
        assert_eq!(io.queued_frames(), 0);
        io.enqueue_copy(&frame(1), 1u8, Class::Ordinary)?;
        io.set_reserved(Budget {
            frames: 1,
            bytes: 4,
        })?;
        assert!(!io.capacity(4, Class::Ordinary));
        assert!(io.capacity(4, Class::Reserved));
        for invalid in [
            Budget {
                frames: usize::MAX,
                bytes: 4,
            },
            Budget {
                frames: 0,
                bytes: usize::MAX - 8,
            },
        ] {
            assert_eq!(io.set_reserved(invalid), Err(Error::Capacity));
            assert!(io.capacity(4, Class::Reserved));
        }
        let before = io.retained_storage_bytes()?;
        io.reserve(4, Class::Reserved)?;
        assert_eq!(io.retained_storage_bytes()?, before + entry_bytes);
        assert_eq!(io.queued_frames(), 1);
        io.enqueue_copy(&[0, 4, 0, 100], 2, Class::Reserved)?;
        assert_eq!(io.set_reserved(Budget::default()), Err(Error::WouldBlock));
        assert_eq!(io.queued_frames(), 2);
        assert_eq!(io.charged_bytes(), 12);
        Ok(())
    })
}

#[test]
fn partially_written_ordinary_body_compacts_followers_and_leaves_reserved_wire_credit()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let head = frame(0x83);
        let control = frame(0x85);
        let next = [0, 4, 0, 100];
        let mut backing = Vec::with_capacity(head.len() + 128);
        backing.extend_from_slice(&head);
        let held = OwnedFrame::new(backing);
        let held_capacity = held.retained_bytes();
        let mut config = limits(Accounting::Remaining, 4, head.len(), 2);
        config.frame_bytes = held_capacity - held.len();
        config.reserved = Budget {
            frames: 1,
            bytes: control.len(),
        };
        let mut io = Framed::new(connection, config)?;
        io.enqueue_owned(held, 1u8, Class::Ordinary)
            .map_err(|r| r.reason)?;
        assert_eq!(
            poll_fn(|cx| io.poll_write(cx)).await?,
            WriteProgress {
                origin: 1,
                bytes: 4,
                complete: false,
            }
        );
        assert!(io.capacity(next.len(), Class::Ordinary));
        let with_spare = || {
            let mut backing = Vec::with_capacity(next.len() + 1);
            backing.extend_from_slice(&next);
            OwnedFrame::new(backing)
        };
        io.enqueue_owned(with_spare(), 2, Class::Ordinary)
            .map_err(|r| r.reason)?;
        assert!(io.tx.body_storage().0 <= held_capacity + next.len());
        assert_eq!(io.tx.body_storage().1, config.frame_bytes);
        assert!(!io.capacity(control.len(), Class::Ordinary));
        io.enqueue_owned(OwnedFrame::copy_from(&control)?, 3, Class::Reserved)
            .map_err(|r| r.reason)?;
        assert_eq!(io.front_origin(), Some(1));
        let before = io.retained_storage_bytes()?;
        assert_eq!(
            poll_fn(|cx| io.poll_write(cx)).await?,
            WriteProgress {
                origin: 1,
                bytes: 4,
                complete: true
            }
        );
        assert_eq!(before - io.retained_storage_bytes()?, held_capacity);
        assert_eq!(io.tx.body_storage().1, 0);
        for (origin, complete) in [(2, true), (3, false), (3, true)] {
            assert_eq!(
                poll_fn(|cx| io.poll_write(cx)).await?,
                WriteProgress {
                    origin,
                    bytes: 4,
                    complete,
                }
            );
        }
        let mut received = [0; 20];
        peer.read_exact(&mut received).await?;
        let (received_head, rest) = received.split_at(head.len());
        let (received_next, received_control) = rest.split_at(next.len());
        assert_eq!(received_head, head);
        assert_eq!(received_control, control);
        assert_eq!(received_next, next);
        let follower = with_spare();
        let spare = follower.retained_bytes() - follower.len();
        io.enqueue_owned(follower, 4, Class::Ordinary)
            .map_err(|r| r.reason)?;
        assert_eq!(io.tx.body_storage().1, spare);
        Ok(())
    })
}

#[test]
fn actual_partial_rx_wait_ready_borrow_and_mutable_secret_erasure_preserve_the_next_frame()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::<()>::new(connection, limits(Accounting::Retained, 1, 32, 4))?;
        let first = frame(0x71);
        let next = frame(0x39);
        peer.write_all(&first[..3]).await?;
        for _ in 0..3 {
            assert!(matches!(
                poll_fn(|cx| io.poll_read(cx)).await?,
                ReadStep::Progress {
                    bytes: 1,
                    complete: false
                }
            ));
        }
        assert!(!io.release_frame());
        assert_eq!(io.read_progress_bytes(), 3);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(5),
                poll_fn(|cx| io.poll_read(cx))
            )
            .await
            .is_err()
        );
        peer.write_all(&first[3..]).await?;
        peer.write_all(&next).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some(first.as_slice()));
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(5),
                poll_fn(|cx| io.poll_read(cx))
            )
            .await
            .is_err()
        );
        assert_eq!(io.frame(), Some(first.as_slice()));
        io.frame_mut().ok_or(Error::NotReady)?[4..].zeroize();
        assert!(io.release_frame());
        assert!(io.rx.as_ref().is_some_and(|rx| rx.reader.is_erased()));
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some(next.as_slice()));
        assert!(io.release_frame());
        assert!(io.rx.as_ref().is_some_and(|rx| rx.reader.is_erased()));
        Ok(())
    })
}

#[test]
fn widening_and_reusing_short_storage_preserves_a_started_shared_frame()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Remaining, 3, 28, 3))?;
        let head = frame(1);
        let wider = [0, 12, 0, 99, 2, 2, 2, 2, 2, 2, 2, 2];
        let last = frame(3);
        io.enqueue_copy(&head, 1, Class::Ordinary)?;
        io.enqueue_copy(&frame(9), 9, Class::Ordinary)?;
        assert_eq!(
            poll_fn(|cx| io.poll_write(cx)).await?,
            WriteProgress {
                origin: 1,
                bytes: 3,
                complete: false,
            }
        );

        assert!(io.queued_origins().copied().eq([1, 9]));
        assert_eq!(
            io.send_queue()
                .remove_unwritten_by_origin(|id| id == 1 || id == 9, |_, _| {}),
            1
        );
        assert!(io.queued_origins().copied().eq([1]));
        let (prefix, suffix) = wider.split_at(5);
        let parts = FrameParts::new(prefix, suffix)?;
        io.send_queue()
            .enqueue_copy_parts(parts, 2, Class::Ordinary)?;
        let shared = io
            .try_share_front(&head[..4], &head[4..])?
            .ok_or(Error::NotReady)?;
        assert_eq!(io.remaining_bytes(), head.len() - 3 + wider.len());
        io.enqueue_copy(&last, 3, Class::Ordinary)?;

        for (origin, len) in [(1, head.len() - 3), (2, wider.len()), (3, last.len())] {
            let mut sent = 0;
            while sent < len {
                let progress = poll_fn(|cx| io.poll_write(cx)).await?;
                sent += progress.bytes;
                assert_eq!(progress.origin, origin);
                assert_eq!(progress.complete, sent == len);
            }
        }
        assert_eq!(io.queued_frames(), 0);
        assert!(io.queued_origins().next().is_none());
        io.retire();
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await?;
        assert_eq!(actual, [head.as_slice(), &wider, &last].concat());
        assert_eq!(shared.bytes(), head);
        Ok(())
    })
}

#[test]
fn rejected_or_unwinding_short_encoders_leave_zeroed_space_for_the_next_frame() -> Result<(), Error>
{
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    const LEN: usize = 12;
    const WIRE: [u8; LEN] = [0, 12, 0, 99, 1, 2, 3, 4, 5, 6, 7, 8];
    let (limits, _) = limits(Accounting::Retained, LEN, LEN, 1).checked(LEN)?;
    let mut tx = FrameTx::new(limits);
    let mut queue = tx.send_queue();
    assert_eq!(
        queue.enqueue_encoded(LEN, 1, Class::Ordinary, |out| {
            out.fill(0xa5);
            Err(Error::Conflict)
        }),
        Err(Error::Conflict)
    );
    assert_eq!(queue.transmit().short_storage(), LEN);
    assert_eq!(queue.transmit().queued_frames(), 0);

    let interrupted = catch_unwind(AssertUnwindSafe(|| {
        queue.enqueue_encoded(LEN, 2, Class::Ordinary, |out| {
            assert_eq!(out, &[0; LEN]);
            out.fill(0x5a);
            resume_unwind(Box::new("encoder interrupted"))
        })
    }));
    assert!(matches!(
        interrupted,
        Err(payload) if payload.downcast_ref::<&str>() == Some(&"encoder interrupted")
    ));
    assert_eq!(queue.transmit().queued_frames(), 0);
    assert_eq!(queue.transmit().charged_bytes(), 0);

    assert_eq!(
        queue.enqueue_encoded_with_origin(
            LEN,
            Class::Ordinary,
            |out| {
                out.copy_from_slice(&WIRE);
                Ok(LEN)
            },
            || Err(Error::Overflow),
        ),
        Err(Error::Overflow)
    );
    assert_eq!(queue.transmit().charged_bytes(), 0);
    assert_eq!(queue.transmit().queued_frames(), 0);

    queue.enqueue_encoded(LEN, 3, Class::Ordinary, |out| {
        assert_eq!(out, &[0; LEN]);
        out.copy_from_slice(&WIRE);
        Ok(LEN)
    })?;
    assert_eq!(
        queue.remove_unwritten(
            |id, bytes| id == 3 && bytes == WIRE,
            |id, len| assert_eq!((id, len), (3, LEN)),
        ),
        1
    );
    assert_eq!(queue.transmit().charged_bytes(), 0);
    Ok(())
}

#[test]
fn heap_encoder_runs_after_admission_and_writes_into_the_queued_allocation() -> Result<(), Error> {
    const LEN: usize = 64;
    let (limits, _) = limits(Accounting::Retained, LEN, LEN, 1).checked(LEN)?;
    let mut tx = FrameTx::new(limits);
    let mut queue = tx.send_queue();
    let mut wire = [0x5a; LEN];
    wire[..4].copy_from_slice(&[0, 64, 0, 99]);
    let mut origin_calls = 0;
    assert!(
        queue
            .enqueue_encoded_with_origin(
                LEN,
                Class::Ordinary,
                |_| Ok(LEN), // A zeroed message header is invalid.
                || {
                    origin_calls += 1;
                    Ok(1)
                },
            )
            .is_err()
    );
    assert_eq!(origin_calls, 0);
    let mut allocation = None;
    let origin = queue.enqueue_encoded_with_origin(
        LEN,
        Class::Ordinary,
        |out| {
            allocation = Some(out.as_ptr());
            out.copy_from_slice(&wire);
            Ok(LEN)
        },
        || {
            origin_calls += 1;
            Ok(1)
        },
    )?;
    assert_eq!(origin, 1);
    assert_eq!(
        queue.enqueue_encoded_with_origin(
            LEN,
            Class::Ordinary,
            |_| Err(Error::Conflict),
            || {
                origin_calls += 1;
                Ok(2)
            }
        ),
        Err(Error::WouldBlock)
    );
    assert_eq!(origin_calls, 1);
    assert_eq!(
        queue.remove_unwritten(
            |id, bytes| id == 1 && bytes == wire && allocation == Some(bytes.as_ptr()),
            |id, len| assert_eq!((id, len), (1, LEN)),
        ),
        1
    );
    Ok(())
}

async fn read_ahead_frame<const N: usize>(
    io: &mut Framed<(), ReceiveAhead<N>>,
) -> io::Result<usize> {
    let mut total = 0;
    loop {
        match poll_fn(|cx| io.poll_read_ahead(cx)).await? {
            BufferedReadStep::Progress {
                native_bytes,
                complete,
            } => {
                total += native_bytes;
                if complete {
                    return Ok(total);
                }
            }
            BufferedReadStep::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }
}

#[test]
fn read_ahead_preserves_held_frames_and_delivers_successors_before_terminal_input()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let first = frame(0x71);
        let second = [0, 4, 0, 100];
        for (tail, error) in [
            (&[][..], None),
            (&[0, 3, 0, 99][..], Some(io::ErrorKind::InvalidData)),
            (&[0, 8, 0, 99, 1][..], Some(io::ErrorKind::UnexpectedEof)),
        ] {
            let (connection, mut peer) = pair().await?;
            let limits = limits(Accounting::Retained, 32, 32, 4);
            let mut io = Framed::<(), ReceiveAhead<32>>::with_read_ahead(
                connection,
                limits,
                ReceiveStorage::Reuse,
            )?;
            let wire = [first.as_slice(), second.as_slice(), tail].concat();
            peer.write_all(&wire).await?;
            peer.shutdown().await?;

            let mut native_bytes = 0;
            for expected in [first.as_slice(), second.as_slice()] {
                native_bytes += read_ahead_frame(&mut io).await?;
                assert_eq!(io.read_progress_bytes(), expected.len());
                assert_eq!(io.frame(), Some(expected));
                let held = poll_fn(|cx| Poll::Ready(io.poll_read_ahead(cx))).await;
                assert!(held.is_pending());
                assert_eq!(io.frame(), Some(expected));
                assert!(io.release_frame());
                assert_eq!(io.read_progress_bytes(), 0);
            }
            assert!((first.len() + second.len()..=wire.len()).contains(&native_bytes));
            loop {
                match poll_fn(|cx| io.poll_read_ahead(cx)).await {
                    Ok(BufferedReadStep::Progress { complete, .. }) => assert!(!complete),
                    Ok(BufferedReadStep::Eof) => {
                        assert_eq!(error, None);
                        break;
                    }
                    Err(failure) => {
                        assert_eq!(Some(failure.kind()), error);
                        break;
                    }
                }
            }
            assert!(io.frame().is_none());
            assert_eq!(io.retained_storage_bytes()?, 0);
        }
        Ok(())
    })
}

#[test]
fn read_ahead_finishes_large_body_without_overreading_and_transfers_its_allocation()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        const STAGING: usize = 64;
        let (connection, mut peer) = pair().await?;
        let limits = limits(Accounting::Retained, MAX_MESSAGE_SIZE + 1, 32, 4);
        let mut io = Framed::<(), ReceiveAhead<STAGING>>::with_read_ahead(
            connection,
            limits,
            ReceiveStorage::TransferLarge,
        )?;
        let size = u16::MAX;
        let mut original = vec![0x71; usize::from(size)];
        original[..2].copy_from_slice(&size.to_be_bytes());
        original[2..4].copy_from_slice(&99_u16.to_be_bytes());
        let successor = frame(0x39);

        peer.write_all(&original[..STAGING]).await?;
        let mut native = 0;
        while io.read_progress_bytes() < STAGING {
            let BufferedReadStep::Progress {
                native_bytes,
                complete,
            } = poll_fn(|cx| io.poll_read_ahead(cx)).await?
            else {
                return Err("EOF before the staged prefix".into());
            };
            assert!(!complete);
            native += native_bytes;
        }
        assert_eq!(native, STAGING);
        assert!(io.take_large_frame().is_none());

        let send = async {
            peer.write_all(&original[STAGING..]).await?;
            peer.write_all(&successor).await?;
            peer.shutdown().await
        };
        let (sent, read) = tokio::join!(send, read_ahead_frame(&mut io));
        sent?;
        assert_eq!(read?, original.len() - STAGING);
        let ptr = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let transferred = io.take_large_frame().ok_or(Error::NotReady)?;
        assert_eq!(transferred.as_ptr(), ptr);
        assert_eq!(transferred.bytes(), original);
        assert_eq!(io.read_progress_bytes(), 0);
        assert_eq!(read_ahead_frame(&mut io).await?, successor.len());
        assert_eq!(io.frame(), Some(successor.as_slice()));
        assert!(io.release_frame());
        assert_eq!(
            poll_fn(|cx| io.poll_read_ahead(cx)).await?,
            BufferedReadStep::Eof
        );
        Ok(())
    })
}

#[test]
fn move_large_receive_preserves_partial_input_and_the_small_cache()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let limits = limits(Accounting::Retained, 65535, 32, 4);
        let mut io =
            Framed::<()>::with_receive_storage(connection, limits, ReceiveStorage::TransferLarge)?;
        let small = frame(0x39);
        peer.write_all(&small).await?;
        rx(&mut io).await?;
        let cached = io.frame().ok_or(Error::NotReady)?.as_ptr();
        assert!(io.take_large_frame().is_none());
        assert!(io.release_frame());

        let size = 48_u16 * 1024 + 1;
        let mut original = vec![0x71; usize::from(size)];
        original[..2].copy_from_slice(&size.to_be_bytes());
        original[2..4].copy_from_slice(&99_u16.to_be_bytes());
        peer.write_all(&original[..4]).await?;
        assert_eq!(
            poll_fn(|cx| io.poll_read(cx)).await?,
            ReadStep::Progress {
                bytes: 4,
                complete: false
            }
        );
        assert!(io.take_large_frame().is_none());
        assert_eq!(io.read_progress_bytes(), 4);
        assert_eq!(io.retained_storage_bytes()?, original.len() + small.len());
        assert_eq!(io.storage_commitment_bytes()?, limits.frame_bytes);

        let (sent, received) = tokio::join!(peer.write_all(&original[4..]), rx(&mut io));
        sent?;
        received?;
        assert!(io.release_frame());
        assert!(io.rx.as_ref().is_some_and(|rx| rx.reader.is_erased()));
        assert_eq!(io.retained_storage_bytes()?, original.len() + small.len());

        let (sent, received) = tokio::join!(peer.write_all(&original), rx(&mut io));
        sent?;
        received?;
        let native = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let taken = io.take_large_frame().ok_or(Error::NotReady)?;
        assert_eq!(taken.as_ptr(), native);
        assert_eq!(taken.bytes(), original);
        assert_eq!(taken.retained_bytes(), original.len());
        assert_eq!(io.read_progress_bytes(), 0);
        assert_eq!(io.retained_storage_bytes()?, small.len());

        peer.write_all(&small).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame().ok_or(Error::NotReady)?.as_ptr(), cached);
        assert_eq!(io.frame(), Some(small.as_slice()));
        assert_eq!(taken.bytes(), original);
        Ok(())
    })
}

#[test]
fn retaining_input_keeps_original_on_refusal_and_charges_hidden_headroom()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_wire::official::message_type::DATASTORE_DATA;

    runtime()?.block_on(async {
        const HEADROOM: usize = 24;
        const SIZE: u16 = 16 * 1024;
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::<()>::with_receive_storage(
            connection,
            limits(Accounting::Retained, 65535, 32, 4),
            const {
                ReceiveStorage::TransferSelected(&[ReceiveLayout::large(DATASTORE_DATA, HEADROOM)])
            },
        )?;
        let mut wire = vec![0x56; usize::from(SIZE)];
        wire[..2].copy_from_slice(&SIZE.to_be_bytes());
        wire[2..4].copy_from_slice(&DATASTORE_DATA.value().to_be_bytes());
        let (sent, received) = tokio::join!(peer.write_all(&wire), rx(&mut io));
        sent?;
        received?;
        let pointer = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let capacity = wire.len() + HEADROOM;
        assert_eq!(io.retained_storage_bytes()?, capacity);
        assert!(matches!(
            io.try_retain_frame(wire.len() - 1, |_, _| Err::<(), _>(Error::Conflict)),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            io.try_retain_frame(capacity, |bytes, retained| {
                assert_eq!(bytes, wire);
                assert_eq!(retained, capacity);
                Err::<(), _>(Error::Conflict)
            }),
            Err(Error::Conflict)
        ));
        assert_eq!(io.frame().ok_or(Error::NotReady)?.as_ptr(), pointer);
        assert_eq!(io.frame(), Some(wire.as_slice()));
        let (original, retained) = io
            .try_retain_frame(capacity, |_, retained| Ok(retained))?
            .ok_or(Error::NotReady)?;
        assert_eq!(original.as_ptr(), pointer);
        assert_eq!(original.retained_bytes(), capacity);
        assert_eq!(original.retained_bytes(), retained);
        assert_eq!(io.retained_storage_bytes()?, 0);

        let (sent, received) = tokio::join!(peer.write_all(&wire), rx(&mut io));
        sent?;
        received?;
        let pointer = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let (copy, retained) = io
            .try_retain_frame(wire.len(), |_, retained| Ok(retained))?
            .ok_or(Error::NotReady)?;
        assert_ne!(copy.as_ptr(), pointer);
        assert_eq!(copy.retained_bytes(), wire.len());
        assert_eq!(copy.retained_bytes(), retained);
        assert_eq!(copy.bytes(), original.bytes());
        assert_eq!(io.read_progress_bytes(), 0);
        Ok(())
    })
}

#[test]
fn bounded_transfer_selects_only_matching_bodies_within_the_wire_extent()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_wire::official::message_type::{DATASTORE_DATA, DATASTORE_GET};

    runtime()?.block_on(async {
        const HEADROOM: usize = 8;
        const MAX_SELECTED: usize = 28;
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::<()>::with_receive_storage(
            connection,
            limits(Accounting::Retained, 64, 32, 4),
            const {
                ReceiveStorage::TransferSelected(&[ReceiveLayout::bounded(
                    DATASTORE_DATA,
                    HEADROOM,
                    MAX_SELECTED,
                )])
            },
        )?;

        let mut wire = [0x62; MAX_SELECTED + 1];
        wire[2..4].copy_from_slice(&DATASTORE_DATA.value().to_be_bytes());
        for size in [HEADER_LEN, MAX_SELECTED, wire.len()] {
            wire[..2].copy_from_slice(&(size as u16).to_be_bytes());
            peer.write_all(&wire[..size]).await?;
            rx(&mut io).await?;
            let pointer = io.frame().ok_or(Error::NotReady)?.as_ptr();
            if size == MAX_SELECTED {
                assert_eq!(io.retained_storage_bytes()?, size + HEADROOM);
                assert!(io.take_large_frame().is_none());
                assert!(matches!(
                    io.try_retain_frame(size + HEADROOM, |_, _| Err::<(), _>(Error::Conflict)),
                    Err(Error::Conflict)
                ));
                assert_eq!(io.frame().ok_or(Error::NotReady)?.as_ptr(), pointer);
            }
            let budget = if size == MAX_SELECTED {
                size + HEADROOM
            } else {
                // A cached body may also move, but only if its entire
                // allocation fits the requested budget.
                size
            };
            let original = io.try_take_frame(budget)?.ok_or(Error::NotReady)?;
            assert_eq!(original.bytes(), &wire[..size]);
            if size == MAX_SELECTED {
                assert_eq!(original.as_ptr(), pointer);
                assert_eq!(original.retained_bytes(), size + HEADROOM);
                assert_eq!(io.retained_storage_bytes()?, 0);
            } else {
                assert_ne!(original.as_ptr(), pointer);
                assert_eq!(original.retained_bytes(), size);
            }
        }

        wire[..2].copy_from_slice(&(MAX_SELECTED as u16).to_be_bytes());
        wire[2..4].copy_from_slice(&DATASTORE_GET.value().to_be_bytes());
        peer.write_all(&wire[..MAX_SELECTED]).await?;
        rx(&mut io).await?;
        let pointer = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let cached = io.try_take_frame(MAX_SELECTED)?.ok_or(Error::NotReady)?;
        assert_ne!(cached.as_ptr(), pointer);
        assert_eq!(cached.bytes(), &wire[..MAX_SELECTED]);
        assert_eq!(io.read_progress_bytes(), 0);
        Ok(())
    })
}

#[test]
fn receive_storage_is_lazy_and_reclaims_a_large_burst_when_idle()
-> Result<(), Box<dyn std::error::Error>> {
    use std::task::{Context, Waker};

    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::<()>::new(connection, limits(Accounting::Retained, 65535, 32, 4))?;
        assert_eq!(
            io.retained_storage_bytes()?,
            0,
            "idle connection allocated RX storage"
        );
        assert_eq!(io.storage_commitment_bytes()?, 65535);

        peer.write_all(&[0, 4, 0, 99]).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some([0, 4, 0, 99].as_slice()));
        assert!(io.release_frame());
        assert_eq!(
            io.retained_storage_bytes()?,
            0,
            "header-only frame allocated RX storage"
        );

        const LARGE: usize = 16 * 1024;
        let mut large = vec![0x71; LARGE];
        large[..4].copy_from_slice(&[0x40, 0, 0, 99]);
        for _ in 0..2 {
            let (sent, received) = tokio::join!(peer.write_all(&large), rx(&mut io));
            sent?;
            received?;
            assert_eq!(io.frame(), Some(large.as_slice()));
            assert_eq!(io.retained_storage_bytes()?, LARGE);
            assert!(io.release_frame());
            assert_eq!(
                io.retained_storage_bytes()?,
                LARGE,
                "burst storage was discarded before another read"
            );
        }
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            io.poll_read_observed(&mut cx),
            ReadPoll::NativePending
        ));
        assert_eq!(
            io.retained_storage_bytes()?,
            0,
            "idle connection kept burst storage"
        );

        let small = frame(0x39);
        peer.write_all(&small).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some(small.as_slice()));
        assert_eq!(io.retained_storage_bytes()?, small.len());
        io.retire();
        assert_eq!(
            io.retained_storage_bytes()?,
            0,
            "retired connection kept RX storage"
        );
        assert_eq!(io.storage_commitment_bytes()?, 0);
        Ok(())
    })
}

#[test]
fn bounded_reader_charges_only_body_growth_and_can_fit_an_exact_frame()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut input = FrameReader::new(connection, 64, 8)?;
        let mut growth_checks = 0;
        let small = [0, 9, 0, 99, 1, 2, 3, 4, 5];
        for _ in 0..2 {
            peer.write_all(&small).await?;
            loop {
                let step = poll_fn(|cx| {
                    input.poll_read_bounded(cx, || {
                        growth_checks += 1;
                        Ok::<_, FrameReadError>(small.len())
                    })
                })
                .await?;
                match step {
                    ReadStep::Progress { complete: true, .. } => break,
                    ReadStep::Progress { .. } => {}
                    ReadStep::Eof => return Err("unexpected EOF".into()),
                }
            }
            assert_eq!(input.frame(), Some(small.as_slice()));
            assert_eq!(input.retained_bytes(), small.len());
            assert!(input.release());
        }
        assert_eq!(growth_checks, 1);

        peer.write_all(&[0, 10, 0, 99]).await?;
        let rejected =
            poll_fn(|cx| input.poll_read_bounded(cx, || Ok::<_, FrameReadError>(small.len())))
                .await;
        assert!(matches!(rejected, Err(FrameReadError::Allocation)));
        assert_eq!(input.used(), HEADER_LEN);
        assert_eq!(input.retained_bytes(), 0);
        assert!(input.frame().is_none());
        Ok(())
    })
}

#[test]
fn cached_frame_transfer_preserves_the_allocation_and_excludes_previous_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::<()>::new(connection, limits(Accounting::Retained, 64, 32, 4))?;
        let mut original = [0x57; 32];
        original[..4].copy_from_slice(&[0, 32, 0, 99]);
        peer.write_all(&original).await?;
        rx(&mut io).await?;
        let allocation = io.frame().ok_or(Error::NotReady)?.as_ptr();
        assert!(io.release_frame());

        let small = frame(0x72);
        peer.write_all(&small).await?;
        rx(&mut io).await?;
        let taken = io
            .rx
            .as_mut()
            .and_then(|rx| rx.reader.take_cached_frame(MAX_MESSAGE_SIZE))
            .ok_or(Error::NotReady)?;
        assert_eq!(taken.as_ptr(), allocation);
        assert_eq!(taken.bytes(), small);
        assert_eq!(io.read_progress_bytes(), 0);
        assert_eq!(io.retained_storage_bytes()?, 0);

        peer.write_all(&original).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some(original.as_slice()));
        assert_eq!(taken.bytes(), small);
        Ok(())
    })
}

#[test]
fn invalid_frame_headers_do_not_allocate_a_body() -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        for header in [[0, 3, 0, 99], [0, 65, 0, 99]] {
            let (connection, mut peer) = pair().await?;
            let mut limits = limits(Accounting::Retained, 8, 32, 4);
            limits.frame_bytes = 64;
            let mut io = Framed::<()>::new(connection, limits)?;
            peer.write_all(&header).await?;
            assert_eq!(
                rx(&mut io).await.err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidData)
            );
            assert_eq!(io.read_progress_bytes(), header.len());
            assert_eq!(io.retained_storage_bytes()?, 0);
            assert!(io.frame().is_none());
        }
        Ok(())
    })
}

#[test]
fn retirement_closes_original_partial_mq_and_wipes_retained_incoming_secrets()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 1, 32, 4))?;
        peer.write_all(&frame(0x61)).await?;
        rx(&mut io).await?;
        assert_eq!(io.frame(), Some(frame(0x61).as_slice()));
        io.enqueue_copy(&frame(0x53), 7u8, Class::Ordinary)?;
        let p = poll_fn(|cx| io.poll_write(cx)).await?;
        assert_eq!(p.bytes, 1);
        assert!(!p.complete);
        let mut first = [0; 1];
        peer.read_exact(&mut first).await?;
        io.retire();
        assert!(io.rx.is_none());
        assert_eq!(io.retained_storage_bytes()?, 0);
        assert!(io.frame().is_none());
        assert!(io.frame_mut().is_none());
        assert_eq!(io.queued_frames(), 0);
        assert_eq!(
            io.enqueue_copy(&frame(1), 8, Class::Ordinary),
            Err(Error::Closed)
        );
        let mut tail = Vec::new();
        peer.read_to_end(&mut tail).await?;
        assert!(tail.is_empty());
        assert_eq!(first, [0]);
        Ok(())
    })
}
#[test]
fn malformed_and_capacity_rejection_keep_original_identity_without_physical_io()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 8, 16, 2))?;
        let bad = vec![0, 7, 0, 99, 1, 2, 3, 4];
        let rejected = match io.enqueue_owned(OwnedFrame::new(bad.clone()), 42u8, Class::Ordinary) {
            Err(r) => r,
            Ok(()) => return Err("invalid original admitted".into()),
        };
        assert_eq!(rejected.reason, Error::InvalidInput);
        assert_eq!(rejected.value.0.bytes(), bad);
        assert_eq!(rejected.value.1, 42);
        assert_eq!(io.remaining_bytes(), 0);
        assert_eq!(io.queued_frames(), 0);
        let mut byte = [0; 1];
        assert_eq!(
            peer.try_read(&mut byte).err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        io.enqueue_copy(&frame(1), 1, Class::Ordinary)?;
        io.enqueue_copy(&frame(2), 2, Class::Ordinary)?;
        assert_eq!(
            io.enqueue_copy(&frame(3), 3, Class::Ordinary),
            Err(Error::WouldBlock)
        );
        assert_eq!(io.remaining_bytes(), 16);
        Ok(())
    })
}
#[test]
fn real_clean_eof_and_partial_truncation_never_create_a_complete_frame()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, peer) = pair().await?;
        let mut clean = Framed::<()>::new(connection, limits(Accounting::Retained, 1, 16, 2))?;
        drop(peer);
        assert_eq!(poll_fn(|cx| clean.poll_read(cx)).await?, ReadStep::Eof);
        assert!(clean.frame().is_none());
        let (connection, mut peer) = pair().await?;
        let mut partial = Framed::<()>::new(connection, limits(Accounting::Retained, 1, 16, 2))?;
        peer.write_all(&[0, 8]).await?;
        drop(peer);
        for _ in 0..2 {
            assert!(matches!(
                poll_fn(|cx| partial.poll_read(cx)).await?,
                ReadStep::Progress {
                    complete: false,
                    ..
                }
            ));
        }
        assert_eq!(
            poll_fn(|cx| partial.poll_read(cx))
                .await
                .err()
                .map(|e| e.kind()),
            Some(io::ErrorKind::UnexpectedEof)
        );
        assert!(partial.frame().is_none());
        partial.retire();
        assert!(partial.rx.is_none());
        Ok(())
    })
}

#[test]
fn truncated_body_releases_receive_allocations_while_original_write_drains()
-> Result<(), Box<dyn std::error::Error>> {
    async fn exercise() -> Result<(), Box<dyn std::error::Error>> {
        const DECLARED: u16 = 32 * 1024;
        let (connection, mut peer) = pair().await?;
        let mut framed = Framed::with_receive_storage(
            connection,
            limits(Accounting::Retained, usize::from(DECLARED), 32, 2),
            ReceiveStorage::TransferLarge,
        )?;
        let outgoing = frame(0xb0);
        framed.enqueue_copy(&outgoing, 21, Class::Ordinary)?;
        let tx_bytes = framed.retained_storage_bytes()?;

        let previous = frame(0x38);
        peer.write_all(&previous).await?;
        rx(&mut framed).await?;
        assert!(framed.release_frame());
        let [high, low] = DECLARED.to_be_bytes();
        let partial = [high, low, 0, 99, 0xa1, 0xa2];
        peer.write_all(&partial).await?;
        peer.shutdown().await?;
        while framed.read_progress_bytes() < partial.len() {
            assert!(matches!(
                poll_fn(|cx| framed.poll_read(cx)).await?,
                ReadStep::Progress {
                    complete: false,
                    ..
                },
            ));
        }
        assert_eq!(
            framed.retained_storage_bytes()?,
            tx_bytes + previous.len() + usize::from(DECLARED),
        );

        let error = poll_fn(|cx| framed.poll_read(cx))
            .await
            .err()
            .ok_or("truncated body did not report EOF")?;
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(framed.read_progress_bytes(), partial.len());
        assert_eq!(framed.retained_storage_bytes()?, tx_bytes);
        assert!(framed.frame().is_none());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            framed.poll_read_observed(&mut cx),
            ReadPoll::Deferred
        ));
        assert_eq!(
            poll_fn(|cx| framed.poll_write(cx)).await?,
            WriteProgress {
                origin: 21,
                bytes: outgoing.len(),
                complete: true
            },
        );
        let mut received = [0; 8];
        peer.read_exact(&mut received).await?;
        assert_eq!(received.as_slice(), outgoing);
        Ok(())
    }
    runtime()?.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(2), exercise()).await?
    })
}

#[test]
fn callback_unwind_cannot_leave_canceled_frames_or_phantom_queue_charge()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 3, 48, 6))?;
        for panic_in_matcher in [false, true] {
            for id in 1..=6 {
                io.enqueue_copy(&frame(id), id, Class::Ordinary)?;
            }
            assert_eq!(
                poll_fn(|cx| io.poll_write(cx)).await?,
                WriteProgress {
                    origin: 1,
                    bytes: 3,
                    complete: false,
                }
            );
            let mut inspected = Vec::new();
            let mut cancelled = Vec::new();
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                io.remove_unwritten(
                    |origin, _| {
                        inspected.push(origin);
                        assert!(!panic_in_matcher || origin != 5, "finite matcher panic");
                        origin % 2 == 0
                    },
                    |origin, _| {
                        cancelled.push(origin);
                        assert!(panic_in_matcher || origin != 4, "finite receipt panic");
                    },
                )
            }));
            assert!(failure.is_err());
            let last_inspected = if panic_in_matcher { 5 } else { 4 };
            assert!(inspected.into_iter().eq(2..=last_inspected));
            assert_eq!(cancelled, [2, 4]);
            assert_eq!(io.remaining_bytes(), 29);
            assert_eq!(io.charged_bytes(), 32);
            assert_eq!(io.queued_frames(), 4);
            let remaining = [1, 3, 5, 6];
            for id in remaining {
                loop {
                    let progress = poll_fn(|cx| io.poll_write(cx)).await?;
                    assert_eq!(progress.origin, id);
                    if progress.complete {
                        break;
                    }
                }
            }
            let mut actual = [0; 32];
            peer.read_exact(&mut actual).await?;
            assert_eq!(actual.as_slice(), remaining.map(frame).concat());
        }
        Ok(())
    })
}

#[test]
fn untracked_vector_write_uses_one_real_progress_quantum_and_preserves_partial_tail()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        for accounting in [Accounting::Remaining, Accounting::Retained] {
            let (connection, mut peer) = pair().await?;
            let mut io = Framed::new(connection, limits(accounting, 14, 32, 4))?;
            io.enqueue_copy(&frame(1), (), Class::Ordinary)?;
            let second = frame(2);
            let (prefix, suffix) = second.split_at(5);
            let suffix =
                SharedFrame::try_new(OwnedFrame::copy_from(suffix)?).map_err(|r| r.reason)?;
            io.send_queue()
                .enqueue_prefixed(prefix, &suffix, (), Class::Ordinary)?;
            io.enqueue_copy(&frame(3), (), Class::Ordinary)?;
            let first = poll_fn(|cx| io.poll_write_untracked_batch(cx)).await?;
            assert_eq!(
                first,
                StreamWriteProgress {
                    bytes: 14,
                    completed_frames: 1
                }
            );
            assert_eq!(io.remaining_bytes(), 10);
            assert_eq!(
                io.charged_bytes(),
                if accounting == Accounting::Retained {
                    16
                } else {
                    10
                }
            );
            let mut removed = 0;
            assert_eq!(io.remove_unwritten(|(), _| true, |(), n| removed += n), 1);
            assert_eq!(removed, 8);
            io.enqueue_copy(&frame(4), (), Class::Ordinary)?;
            let second = poll_fn(|cx| io.poll_write_untracked_batch(cx)).await?;
            assert_eq!(
                second,
                StreamWriteProgress {
                    bytes: 10,
                    completed_frames: 2
                }
            );
            assert_eq!(io.remaining_bytes(), 0);
            assert_eq!(io.charged_bytes(), 0);

            let final_frame = frame(5);
            let (prefix, suffix) = final_frame.split_at(5);
            let suffix =
                SharedFrame::try_new(OwnedFrame::copy_from(suffix)?).map_err(|r| r.reason)?;
            io.send_queue()
                .enqueue_prefixed(prefix, &suffix, (), Class::Ordinary)?;
            assert_eq!(
                poll_fn(|cx| io.poll_write_untracked_batch(cx)).await?,
                StreamWriteProgress {
                    bytes: final_frame.len(),
                    completed_frames: 1
                }
            );

            let mut got = [0; 32];
            peer.read_exact(&mut got).await?;
            assert_eq!(
                got.as_slice(),
                [frame(1), frame(2), frame(4), final_frame].concat()
            );
            // Untracked batching has no synthetic operation receipts to consume.
            assert_eq!(io.queued_frames(), 0);
        }
        Ok(())
    })
}

#[test]
fn fixed_frame_spare_recovers_original_storage_only_after_complete_writes()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 12, 32, 4))?;
        let mut spare = FixedFrameSpare::new(8)?;
        let mut first = spare.prepare()?;
        let mut second = spare.prepare()?;
        first.copy_from_slice(&frame(1));
        second.copy_from_slice(&frame(2));
        let first_allocation = first.as_ptr();
        let second_allocation = second.as_ptr();
        for original in [first, second] {
            io.enqueue_owned(original.freeze(), (), Class::Ordinary)
                .map_err(|rejected| rejected.reason)?;
        }
        assert_eq!(
            poll_fn(|cx| io.poll_write_untracked_batch_reusing(cx, &mut spare)).await?,
            StreamWriteProgress {
                bytes: 12,
                completed_frames: 1,
            }
        );
        let recycled = spare.prepare()?;
        assert_eq!(recycled.as_ptr(), first_allocation);
        assert_eq!(recycled.bytes(), &[0; 8]);
        let while_partial = spare.prepare()?;
        assert_ne!(while_partial.as_ptr(), second_allocation);

        assert_eq!(
            poll_fn(|cx| io.poll_write_untracked_batch_reusing(cx, &mut spare)).await?,
            StreamWriteProgress {
                bytes: 4,
                completed_frames: 1,
            }
        );
        let mut slot = Some(spare);
        assert!(matches!(
            FixedFrameSpare::select(&mut slot, 0),
            Err(Error::InvalidInput)
        ));
        let recycled = FixedFrameSpare::select(&mut slot, 8)?.prepare()?;
        assert_eq!(recycled.as_ptr(), second_allocation);
        assert_eq!(recycled.bytes(), &[0; 8]);
        assert_eq!(io.charged_bytes(), 0);
        let mut got = [0; 16];
        peer.read_exact(&mut got).await?;
        assert_eq!(got.as_slice(), [frame(1), frame(2)].concat());
        Ok(())
    })
}

#[test]
fn tagged_write_reuses_storage_without_releasing_the_partial_origin()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 4, 16, 2))?;
        let mut spare = FixedFrameSpare::new(8)?;
        let mut first = spare.prepare()?;
        let original = frame(1);
        first.copy_from_slice(&original);
        let allocation = first.as_ptr();
        io.enqueue_owned(first.freeze(), 17, Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        io.enqueue_copy(&frame(2), 23, Class::Ordinary)?;

        assert_eq!(
            poll_fn(|cx| io.poll_write_reusing(cx, &mut spare)).await?,
            WriteProgress {
                origin: 17,
                bytes: 4,
                complete: false
            }
        );
        let while_partial = spare.prepare()?;
        assert_ne!(while_partial.as_ptr(), allocation);
        assert_eq!(
            poll_fn(|cx| io.poll_write_reusing(cx, &mut spare)).await?,
            WriteProgress {
                origin: 17,
                bytes: 4,
                complete: true
            }
        );
        let recovered = spare.prepare()?;
        assert_eq!(recovered.as_ptr(), allocation);
        assert_eq!(recovered.bytes(), &[0; 8]);
        assert_eq!(io.queued_frames(), 1);
        let mut received = [0; 8];
        peer.read_exact(&mut received).await?;
        assert_eq!(received.as_slice(), original.as_slice());
        Ok(())
    })
}

#[test]
fn tagged_writes_fill_distinct_matching_spares_only_after_the_last_byte()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 4, 16, 2))?;
        let mut spares = [
            FixedFrameSpare::new(9)?,
            FixedFrameSpare::new(8)?,
            FixedFrameSpare::new(8)?,
        ];
        let mut allocations = Vec::new();
        for origin in [1, 2] {
            let mut bytes = spares[1].prepare_append()?;
            assert!(bytes.is_empty());
            assert_eq!(bytes.capacity(), 8);
            bytes.extend_from_slice(&frame(origin));
            allocations.push(bytes.as_ptr());
            io.enqueue_owned(OwnedFrame::from_zeroizing(bytes), origin, Class::Ordinary)
                .map_err(|rejected| rejected.reason)?;
        }
        for origin in [1, 2] {
            for complete in [false, true] {
                let progress = poll_fn(|cx| io.poll_write_with_spares(cx, &mut spares)).await?;
                assert_eq!(
                    progress,
                    WriteProgress {
                        origin,
                        bytes: 4,
                        complete
                    }
                );
                if !complete {
                    let extra = spares[usize::from(origin)].prepare()?;
                    assert!(!allocations.contains(&extra.as_ptr()));
                }
            }
        }
        let mut received = [0; 16];
        peer.read_exact(&mut received).await?;
        assert_eq!(received.as_slice(), [frame(1), frame(2)].concat());
        for (spare, original) in spares[1..].iter_mut().zip(allocations) {
            let recovered = spare.prepare()?;
            assert_eq!(recovered.as_ptr(), original);
            assert_eq!(recovered.bytes(), &[0; 8]);
        }
        Ok(())
    })
}

#[test]
fn write_drain_reclaims_burst_storage_without_an_idle_poll()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let original = frame(8);
        let frames = DRAIN_REUSE_BYTES / FrameTx::<()>::entry_size() + 1;
        let bytes = frames * original.len();
        for batch in [false, true] {
            let (connection, mut peer) = pair().await?;
            let mut io = Framed::new(
                connection,
                limits(Accounting::Retained, bytes, bytes, frames),
            )?;
            for _ in 0..frames {
                io.enqueue_copy(&original, (), Class::Ordinary)?;
            }
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                io.poll_read_observed(&mut cx),
                ReadPoll::NativePending
            ));
            assert!(io.retained_storage_bytes()? > DRAIN_REUSE_BYTES);

            let mut observed = vec![0; bytes];
            let send = async {
                while io.queued_frames() != 0 {
                    if batch {
                        poll_fn(|cx| io.poll_write_untracked_batch(cx)).await?;
                    } else {
                        poll_fn(|cx| io.poll_write(cx)).await?;
                    }
                }
                Ok::<(), io::Error>(())
            };
            let (sent, received) = tokio::join!(send, peer.read_exact(&mut observed));
            sent?;
            received?;
            assert!(io.retained_storage_bytes()? <= DRAIN_REUSE_BYTES);
            assert!(
                observed
                    .chunks_exact(original.len())
                    .all(|row| row == original)
            );
            assert_eq!(io.remaining_bytes(), 0);
        }
        Ok(())
    })
}

#[test]
fn canceling_a_staged_burst_reclaims_storage_without_a_socket() -> Result<(), Error> {
    let original = frame(9);
    let frames = DRAIN_REUSE_BYTES / FrameTx::<usize>::entry_size() + 1;
    let bytes = frames * original.len();
    let config = limits(Accounting::Remaining, bytes, bytes, frames);
    let (send, receive) = config.checked(config.frame_bytes)?;
    let mut staged = StagedFrames::new(send, receive);
    let mut queue = staged.send_queue();
    for origin in 0..frames {
        queue.enqueue_copy(&original, origin, Class::Ordinary)?;
    }
    assert!(queue.transmit().retained_bytes()? > DRAIN_REUSE_BYTES);
    let mut next = 0;
    assert_eq!(
        queue.remove_unwritten_by_origin(
            |_| true,
            |origin, len| {
                assert_eq!(origin, next);
                assert_eq!(len, original.len());
                next += 1;
            },
        ),
        frames,
    );
    assert_eq!(next, frames);
    assert_eq!(queue.transmit().remaining(), 0);
    assert!(queue.transmit().retained_bytes()? <= DRAIN_REUSE_BYTES);
    Ok(())
}

#[test]
fn idle_poll_releases_drained_tx_table_and_keeps_the_original_connection()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let original = frame(8);
        let shared = SharedFrame::try_new(OwnedFrame::copy_from(&original)?)
            .map_err(|rejected| rejected.reason)?;
        let frames = IDLE_REUSE_BYTES / FrameTx::<()>::entry_size() + 1;
        let mut io = Framed::new(
            connection,
            limits(Accounting::Retained, 256, frames * 8, frames),
        )?;
        for _ in 0..frames {
            io.enqueue_frame(shared.clone().into(), (), Class::Ordinary)
                .map_err(|rejected| rejected.reason)?;
        }
        let before = io.retained_storage_bytes()?;
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            io.poll_read_observed(&mut cx),
            ReadPoll::NativePending
        ));
        assert_eq!(io.retained_storage_bytes()?, before);

        let mut observed = vec![0; frames * original.len()];
        let send = async {
            while io.queued_frames() != 0 {
                poll_fn(|cx| io.poll_write_untracked_batch(cx)).await?;
            }
            Ok::<(), io::Error>(())
        };
        let (sent, received) = tokio::join!(send, peer.read_exact(&mut observed));
        sent?;
        received?;
        assert!(
            observed
                .chunks_exact(original.len())
                .all(|row| row == original)
        );
        assert_eq!(io.remaining_bytes(), 0);
        assert_eq!(
            io.retained_storage_bytes()?,
            before - frames * shared.retained_bytes()
        );
        assert!(matches!(
            io.poll_read_observed(&mut cx),
            ReadPoll::NativePending
        ));
        assert_eq!(io.retained_storage_bytes()?, 0);

        io.enqueue_copy(&original, (), Class::Ordinary)?;
        assert!(poll_fn(|cx| io.poll_write(cx)).await?.complete);
        let mut observed = [0; 8];
        peer.read_exact(&mut observed).await?;
        assert_eq!(observed.as_slice(), original);
        let warm = io.retained_storage_bytes()?;
        assert!(warm != 0);
        assert!(matches!(
            io.poll_read_observed(&mut cx),
            ReadPoll::NativePending
        ));
        assert_eq!(io.retained_storage_bytes()?, warm);
        Ok(())
    })
}

#[test]
fn write_shutdown_preserves_original_drain_and_independent_receive_half()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let mut io = Framed::new(connection, limits(Accounting::Retained, 3, 64, 4))?;
        let original = frame(7);
        io.enqueue_copy(&original, 41_u8, Class::Ordinary)?;
        let refused = poll_fn(|cx| io.poll_shutdown(cx)).await;
        assert!(matches!(refused, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        assert_eq!(io.remaining_bytes(), original.len());
        let mut written = 0;
        while io.queued_frames() != 0 {
            let progress = poll_fn(|cx| io.poll_write(cx)).await?;
            assert_eq!(progress.origin, 41);
            written += progress.bytes;
        }
        assert_eq!(written, original.len());
        poll_fn(|cx| io.poll_shutdown(cx)).await?;
        poll_fn(|cx| io.poll_shutdown(cx)).await?;
        assert!(!io.capacity(8, Class::Ordinary));
        let rejected = match io.enqueue_owned(OwnedFrame::new(frame(9)), 42, Class::Ordinary) {
            Err(rejected) => rejected,
            Ok(()) => return Err("shutdown admitted a new frame".into()),
        };
        assert_eq!(rejected.reason, Error::Closed);
        assert_eq!(rejected.value.1, 42);
        assert_eq!(rejected.value.0.bytes(), frame(9));
        let mut observed = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), peer.read_to_end(&mut observed)).await??;
        assert_eq!(observed, original);
        let response = frame(8);
        peer.write_all(&response).await?;
        tokio::time::timeout(std::time::Duration::from_secs(2), rx(&mut io)).await??;
        assert_eq!(io.frame(), Some(response.as_slice()));
        io.retire();
        assert!(matches!(poll_fn(|cx| io.poll_shutdown(cx)).await, Err(error) if error.kind() == io::ErrorKind::NotConnected));
        Ok(())
    })
}

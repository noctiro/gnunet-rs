//! Actual original-socket, token, storage and resource-boundary regressions.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Physical ownership assertions accompany fallible local setup"
)]
use super::*;
use std::future::poll_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
            io.send_queue()
                .enqueue_prefixed(&invalid, suffix.clone(), 3, Class::Ordinary),
            Err(Error::Truncated)
        );
        assert_eq!(io.charged_bytes(), 0);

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
        for out in &io.tx.output {
            let (queued_prefix, queued_suffix) = out.frame.window(&io.tx.short, 0, usize::MAX);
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
        let entry_bytes = std::mem::size_of::<Out<u8>>();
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

        assert_eq!(io.remove_unwritten(|id, _| id == 9, |_, _| {}), 1);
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
    let mut tx = FrameTx::default();
    let limits = limits(Accounting::Retained, LEN, LEN, 1);
    let mut queue = SendQueue {
        tx: &mut tx,
        limits: &limits,
    };
    assert_eq!(
        queue.enqueue_encoded(LEN, 1, Class::Ordinary, |out| {
            out.fill(0xa5);
            Err(Error::Conflict)
        }),
        Err(Error::Conflict)
    );
    assert_eq!(queue.tx.short.retained_bytes(), LEN);
    assert!(queue.tx.output.is_empty());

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
    assert!(queue.tx.output.is_empty());
    assert_eq!(queue.tx.retained, 0);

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
    assert_eq!(queue.tx.retained, 0);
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
            ReceiveStorage::TransferSelected(&[ReceiveLayout {
                message_type: DATASTORE_DATA,
                headroom: HEADROOM,
            }]),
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
            io.try_retain_frame(wire.len() - 1, |_| Err::<(), _>(Error::Conflict)),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            io.try_retain_frame(capacity, |bytes| {
                assert_eq!(bytes, wire);
                Err::<(), _>(Error::Conflict)
            }),
            Err(Error::Conflict)
        ));
        assert_eq!(io.frame().ok_or(Error::NotReady)?.as_ptr(), pointer);
        assert_eq!(io.frame(), Some(wire.as_slice()));
        let (original, ()) = io
            .try_retain_frame(capacity, |_| Ok(()))?
            .ok_or(Error::NotReady)?;
        assert_eq!(original.as_ptr(), pointer);
        assert_eq!(original.retained_bytes(), capacity);
        assert_eq!(io.retained_storage_bytes()?, 0);

        let (sent, received) = tokio::join!(peer.write_all(&wire), rx(&mut io));
        sent?;
        received?;
        let pointer = io.frame().ok_or(Error::NotReady)?.as_ptr();
        let (copy, ()) = io
            .try_retain_frame(wire.len(), |_| Ok(()))?
            .ok_or(Error::NotReady)?;
        assert_ne!(copy.as_ptr(), pointer);
        assert_eq!(copy.retained_bytes(), wire.len());
        assert_eq!(copy.bytes(), original.bytes());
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
            .and_then(|rx| rx.reader.take_cached_frame())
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
            let mut got = [0; 24];
            peer.read_exact(&mut got).await?;
            assert_eq!(got.as_slice(), [frame(1), frame(2), frame(4)].concat());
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
        let recycled = spare.prepare()?;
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
fn idle_poll_releases_drained_tx_table_and_keeps_the_original_connection()
-> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (connection, mut peer) = pair().await?;
        let original = frame(8);
        let shared = SharedFrame::try_new(OwnedFrame::copy_from(&original)?)
            .map_err(|rejected| rejected.reason)?;
        let frames = 256;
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

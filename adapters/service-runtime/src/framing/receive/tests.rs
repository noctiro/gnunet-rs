use super::*;
use gnunet_wire::official::{FrameBuffer, MessageType};
use std::task::Waker;

#[test]
fn pipe_reader_moves_a_complete_body_without_rereading_or_copying_it() -> Result<(), Error> {
    const FIRST: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const SECOND: &[u8] = &[0, 8, 0, 99, 6, 7, 8, 9];
    let mut cx = Context::from_waker(Waker::noop());
    let bytes = [FIRST, SECOND].concat();
    let mut reader = ReadBounds::new(8..=64, 6)?.bind(bytes.as_slice());
    assert_eq!(reader.retained_bytes(), 0);
    assert_eq!(reader.progress(), None);

    assert!(matches!(
        reader.poll_read(&mut cx),
        Poll::Ready(Ok(ReadStep::Progress {
            bytes: HEADER_LEN,
            complete: false
        }))
    ));
    assert_eq!(reader.progress(), Some((HEADER_LEN, FIRST.len())));
    assert!(reader.take_cached_frame(64).is_none());
    assert!(matches!(
        reader.poll_read(&mut cx),
        Poll::Ready(Ok(ReadStep::Progress {
            bytes: 5,
            complete: true
        }))
    ));
    let view = reader.frame().ok_or(Error::Truncated)?;
    assert_eq!(view, FIRST);
    let original = view.as_ptr();
    assert!(reader.poll_read(&mut cx).is_pending());
    let retained = reader.retained_bytes();
    assert!(retained > FIRST.len());
    assert!(reader.take_cached_frame(FIRST.len()).is_none());
    assert_eq!(reader.frame(), Some(FIRST));
    let owned = reader.take_cached_frame(retained).ok_or(Error::Truncated)?;
    assert_eq!(owned.as_ptr(), original);
    assert_eq!(reader.retained_bytes(), 0);
    assert_eq!(reader.progress(), None);

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert_eq!(reader.frame(), Some(SECOND));
    assert_eq!(owned.bytes(), FIRST);
    assert!(reader.release());
    assert!(matches!(
        reader.poll_read(&mut cx),
        Poll::Ready(Ok(ReadStep::Eof))
    ));
    Ok(())
}

#[test]
fn recycled_body_reuses_its_allocation_and_keeps_the_next_read_cursor() -> Result<(), Error> {
    const LIMIT: usize = 64;
    const KIND: MessageType = MessageType::new(99);
    const SELECTED: &[ReceiveLayout] = &[ReceiveLayout::bounded(KIND, 4, LIMIT)];
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = [1; 32];
    MessageHeader::new(KIND, first.len() - HEADER_LEN)?.encode(&mut first)?;

    for (storage, len) in [
        (ReceiveStorage::Reuse, 17),
        (ReceiveStorage::TransferSelected(SELECTED), first.len()),
    ] {
        let mut next = [2; 32];
        MessageHeader::new(KIND, len - HEADER_LEN)?.encode(&mut next)?;
        let next = &next[..len];
        let bytes = [first.as_slice(), next, next].concat();
        let mut reader = ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?
            .bind_with_storage(bytes.as_slice(), storage);
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(reader.take_body_frame().is_none());
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let original = reader.frame().ok_or(Error::NotReady)?.as_ptr();
        let owned = reader.take_body_frame().ok_or(Error::NotReady)?;
        assert_eq!(owned.as_ptr(), original);
        assert_eq!(owned.bytes(), first);
        let capacity = owned.retained_bytes();
        reader.recycle_body_frame(owned);
        assert!(reader.is_erased());
        assert_eq!(reader.retained_bytes(), capacity);
        assert_eq!(reader.progress(), None);

        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let frame = reader.frame().ok_or(Error::NotReady)?;
        assert_eq!(frame.as_ptr(), original);
        assert_eq!(frame, next);
        let owned = reader.take_body_frame().ok_or(Error::NotReady)?;

        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        reader.recycle_body_frame(owned);
        assert_eq!(reader.progress(), Some((HEADER_LEN, len)));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert_eq!(reader.frame(), Some(next));
    }
    Ok(())
}

#[test]
fn detached_payload_reuse_obeys_full_capacity_and_partial_read_boundaries() -> Result<(), Error> {
    let bytes = [0, 8, 0, 99, 1, 2, 3, 4];
    let mut reader = ReadBounds::new(4..=8, 8)?.bind(bytes.as_slice());
    let mut cx = Context::from_waker(Waker::noop());
    reader.recycle_payload(FrameBuffer::copy_from(&[0xff], 8)?.freeze());
    assert_eq!(reader.retained_bytes(), 0);

    let payload = FrameBuffer::copy_from(&[0xff], 7)?.freeze();
    let original = payload.as_ptr();
    reader.recycle_payload(payload);
    assert_eq!(reader.retained_bytes(), 8);
    assert!(reader.is_erased());
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    reader.recycle_payload(FrameBuffer::copy_from(&[0x73], 7)?.freeze());
    assert_eq!(reader.progress(), Some((HEADER_LEN, bytes.len())));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let complete = reader.frame().ok_or(Error::NotReady)?;
    assert_eq!(complete, bytes);
    assert_eq!(complete[7..].as_ptr(), original);
    Ok(())
}

#[test]
fn cached_and_transferable_frames_reuse_a_compatible_allocation() -> Result<(), Error> {
    const LIMIT: usize = 64;
    const HEADROOM: usize = 4;
    const CACHED: MessageType = MessageType::new(99);
    const TRANSFER: MessageType = MessageType::new(100);
    const SELECTED: &[ReceiveLayout] = &[ReceiveLayout::bounded(TRANSFER, HEADROOM, LIMIT)];

    fn frame<const N: usize>(kind: MessageType, fill: u8) -> Result<[u8; N], Error> {
        let mut bytes = [fill; N];
        MessageHeader::new(kind, N - HEADER_LEN)?.encode(&mut bytes)?;
        Ok(bytes)
    }

    let first = frame::<16>(CACHED, 1)?;
    let second = frame::<12>(TRANSFER, 2)?;
    let third = frame::<16>(CACHED, 3)?;
    let oversized = frame::<17>(TRANSFER, 4)?;
    let stream = [first.as_slice(), &second, &third, &oversized].concat();
    let mut reader = ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind_with_storage(
        stream.as_slice(),
        ReceiveStorage::TransferSelected(SELECTED),
    );
    let mut cx = Context::from_waker(Waker::noop());
    let refuse_new_storage = || Err::<usize, _>(FrameReadError::Allocation);

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let original = reader.frame().ok_or(Error::NotReady)?.as_ptr();
    let capacity = reader.retained_bytes();
    assert!(reader.release());

    for (bytes, offset) in [(second.as_slice(), HEADROOM), (&third, 0)] {
        assert!(matches!(
            reader.poll_read_bounded(&mut cx, refuse_new_storage),
            Poll::Ready(Ok(ReadStep::Progress {
                complete: false,
                ..
            }))
        ));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let received = reader.frame().ok_or(Error::NotReady)?;
        assert_eq!(received, bytes);
        assert_eq!(received.as_ptr(), original.wrapping_add(offset));
        assert_eq!(reader.retained_bytes(), capacity);
        assert!(reader.release());
        assert!(reader.is_erased());
    }

    assert!(matches!(
        reader.poll_read_bounded(&mut cx, refuse_new_storage),
        Poll::Ready(Err(FrameReadError::Allocation))
    ));
    assert_eq!(reader.retained_bytes(), 0);
    assert_eq!(reader.progress(), Some((HEADER_LEN, HEADER_LEN)));
    Ok(())
}

#[test]
fn idle_keeps_only_one_small_backing_and_drops_burst_storage() -> Result<(), Error> {
    let mut backing = Backing::default();
    let limit = CACHE_REUSE_BYTES * 3;
    for (cached, transfer, expected) in [
        (64, 512, 512),
        (512, 64, 512),
        (64, CACHE_REUSE_BYTES + 1, 64),
        (CACHE_REUSE_BYTES + 1, CACHE_REUSE_BYTES, CACHE_REUSE_BYTES),
        (CACHE_REUSE_BYTES + 1, CACHE_REUSE_BYTES + 1, 0),
    ] {
        for (body, size) in [(Body::Cached, cached), (Body::Transferable, transfer)] {
            let mut frame = FrameBuffer::zeroed(size, 0)?;
            frame.fill(0x73);
            backing.recycle(body, frame.freeze(), limit);
        }
        backing.trim_idle();
        assert!(backing.is_erased());
        assert_eq!(backing.retained_bytes(), expected);
        assert_eq!(backing.get(Body::Cached).retained_bytes(), expected);
        backing = Backing::default();
    }
    Ok(())
}

#[test]
fn recycling_erases_hidden_prefix_before_another_frame_can_borrow_it() -> Result<(), Error> {
    const PREFIX: &[u8] = b"old prefix";
    const BODY: &[u8] = b"old body";
    const LIMIT: usize = PREFIX.len() + BODY.len();
    let mut frame = FrameBuffer::copy_from_parts(PREFIX, BODY)?;
    let mut input = frame.input();
    input.skip_prefix(PREFIX.len())?;
    let original = input.bytes().as_ptr();
    let owned = input.try_retain(LIMIT)?;
    assert_eq!(owned.bytes().as_ptr(), original);

    let mut backing = Backing::default();
    backing.recycle(Body::Transferable, owned, LIMIT);
    assert_eq!(backing.retained_bytes(), LIMIT);
    let (out, ()) = backing
        .get_mut(Body::Transferable)
        .input()
        .try_take_buffer_with_prefix(PREFIX.len(), LIMIT, |bytes| {
            assert_eq!(bytes, &[0; LIMIT]);
            Ok::<(), Error>(())
        })?
        .ok_or(Error::NotReady)?;
    assert_eq!(out.bytes().as_ptr().wrapping_add(PREFIX.len()), original);
    Ok(())
}

#[test]
fn pipe_reader_refuses_bad_extents_and_reports_the_retired_prefix() -> Result<(), Error> {
    let mut cx = Context::from_waker(Waker::noop());
    let bounds = ReadBounds::new(8..=64, 64)?;
    for (header, expected) in [
        ([0, 7, 0, 99], FrameReadError::MalformedLength),
        ([0, 65, 0, 99], FrameReadError::FrameLimit),
    ] {
        let mut reader = bounds.bind(header.as_slice());
        let Poll::Ready(Err(observed)) = reader.poll_read(&mut cx) else {
            return Err(Error::InvalidInput);
        };
        assert_eq!(
            core::mem::discriminant(&observed),
            core::mem::discriminant(&expected)
        );
        assert_eq!(reader.retained_bytes(), 0);
        assert_eq!(reader.progress(), Some((HEADER_LEN, HEADER_LEN)));
    }

    let mut reader = bounds.bind(&[0, 9, 0, 99, 1, 2][..]);
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(
        reader.poll_read(&mut cx),
        Poll::Ready(Err(FrameReadError::Truncated))
    ));
    assert_eq!(reader.retained_bytes(), 0);
    assert_eq!(reader.progress(), Some((6, 9)));
    Ok(())
}

#[test]
fn retaining_cached_frames_moves_only_a_suitably_sized_allocation() -> Result<(), Error> {
    const FRAME: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const HEADER_ONLY: &[u8] = &[0, 4, 0, 99];
    const LIMIT: usize = 64;
    let mut cx = Context::from_waker(Waker::noop());
    let mut wide = [0; 32];
    MessageHeader::new(MessageType::new(99), wide.len() - HEADER_LEN)?.encode(&mut wide)?;

    for (prefix, limit, moves) in [
        (&[][..], LIMIT, true),
        (&[][..], FRAME.len(), false),
        (wide.as_slice(), LIMIT, false),
    ] {
        let bytes = [prefix, FRAME, HEADER_ONLY].concat();
        let mut reader = ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind(bytes.as_slice());
        if !prefix.is_empty() {
            assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
            assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
            assert_eq!(reader.frame(), Some(prefix));
            assert!(reader.release());
        }

        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(reader.try_take_frame(limit)?.is_none());
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let original = reader.frame().ok_or(Error::Truncated)?.as_ptr();
        assert!(matches!(
            reader.try_retain_frame(FRAME.len() - 1, |_, _| Err::<(), _>(Error::Conflict)),
            Err(Error::Capacity)
        ));
        assert!(matches!(
            reader.try_retain_frame(limit, |bytes, retained| {
                assert_eq!(bytes, FRAME);
                assert_eq!(retained, if moves { 16 } else { FRAME.len() });
                Err::<(), _>(Error::Conflict)
            }),
            Err(Error::Conflict)
        ));
        assert_eq!(reader.frame().ok_or(Error::Truncated)?.as_ptr(), original);
        assert_eq!(reader.progress(), Some((FRAME.len(), FRAME.len())));

        let frame = reader.try_take_frame(limit)?.ok_or(Error::Truncated)?;
        assert_eq!(frame.bytes(), FRAME);
        assert_eq!(frame.as_ptr() == original, moves);
        assert_eq!(frame.retained_bytes(), if moves { 16 } else { FRAME.len() });
        assert_eq!(reader.progress(), None);
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let header = reader
            .try_take_frame(HEADER_ONLY.len())?
            .ok_or(Error::Truncated)?;
        assert_eq!(header.bytes(), HEADER_ONLY);
        assert_eq!(reader.progress(), None);
    }
    Ok(())
}

#[test]
fn declining_a_retainable_cached_input_keeps_the_allocation_for_the_next_frame() -> Result<(), Error>
{
    const FRAME: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const LIMIT: usize = 32;
    let mut cx = Context::from_waker(Waker::noop());
    let bytes = [FRAME, FRAME].concat();
    let mut reader = ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind(bytes.as_slice());

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let original = reader.frame().ok_or(Error::Truncated)?.as_ptr();
    let capacity = reader.retained_bytes();
    let (data, pointer) = reader
        .with_retainable_frame_input(LIMIT, |input| {
            (input.bytes() == FRAME, input.bytes().as_ptr())
        })
        .ok_or(Error::NotReady)?;
    assert!(data);
    assert_eq!(pointer, original);
    assert_eq!(reader.frame(), Some(FRAME));
    assert_eq!(reader.retained_bytes(), capacity);
    assert!(reader.release());

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let owned = reader
        .with_retainable_frame_input(LIMIT, |mut input| {
            input.skip_prefix(HEADER_LEN)?;
            input.try_retain(LIMIT)
        })
        .ok_or(Error::NotReady)??;
    assert_eq!(owned.bytes().as_ptr(), original.wrapping_add(HEADER_LEN));
    assert_eq!(owned.bytes(), &FRAME[HEADER_LEN..]);
    assert_eq!(owned.retained_bytes(), capacity);
    assert!(reader.frame().is_none());
    assert_eq!(reader.retained_bytes(), 0);
    Ok(())
}

#[test]
fn unwinding_advances_the_cursor_only_after_the_backing_moves() -> Result<(), Error> {
    use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

    const FRAME: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const LIMIT: usize = 32;
    const SELECTED: ReceiveStorage =
        ReceiveStorage::TransferSelected(&[ReceiveLayout::exact(MessageType::new(99))]);
    let mut cx = Context::from_waker(Waker::noop());
    let source = [FRAME, FRAME].concat();
    for policy in [ReceiveStorage::Reuse, SELECTED] {
        let mut reader = ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?
            .bind_with_storage(source.as_slice(), policy);
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let original = reader.frame().ok_or(Error::NotReady)?.as_ptr();
        let interrupted: Result<Option<()>, _> = catch_unwind(AssertUnwindSafe(|| {
            reader.with_retainable_frame_input(LIMIT, |_| resume_unwind(Box::new("before handoff")))
        }));
        assert!(interrupted.is_err());
        assert_eq!(reader.frame().ok_or(Error::NotReady)?.as_ptr(), original);

        let mut retained = None;
        let interrupted = catch_unwind(AssertUnwindSafe(|| {
            reader.with_retainable_frame_input(LIMIT, |mut input| -> Result<(), Error> {
                retained = Some(input.try_retain(LIMIT)?);
                resume_unwind(Box::new("after handoff"))
            })
        }));
        assert!(interrupted.is_err());
        let retained = retained.ok_or(Error::NotReady)?;
        assert_eq!(retained.as_ptr(), original);
        assert_eq!(reader.progress(), None);
        assert_eq!(reader.retained_bytes(), 0);
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert_eq!(reader.frame(), Some(FRAME));
    }
    Ok(())
}

#[test]
fn retaining_selected_frames_accounts_for_headroom_before_detaching() -> Result<(), Error> {
    const FRAME: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const HEADROOM: usize = 8;
    const LIMIT: usize = FRAME.len() + HEADROOM;
    const STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[ReceiveLayout::bounded(
        MessageType::new(99),
        HEADROOM,
        FRAME.len(),
    )]);
    let bytes = [FRAME, FRAME].concat();
    let mut reader =
        ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind_with_storage(bytes.as_slice(), STORAGE);
    let mut cx = Context::from_waker(Waker::noop());

    for (limit, moves) in [(FRAME.len(), false), (LIMIT, true)] {
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
        let original = reader.frame().ok_or(Error::Truncated)?.as_ptr();
        assert!(matches!(
            reader.try_retain_frame(limit, |bytes, retained| {
                assert_eq!(bytes, FRAME);
                assert_eq!(retained, limit);
                Err::<(), _>(Error::Conflict)
            }),
            Err(Error::Conflict)
        ));
        assert_eq!(reader.frame().ok_or(Error::Truncated)?.as_ptr(), original);
        let frame = reader.try_take_frame(limit)?.ok_or(Error::Truncated)?;
        assert_eq!(frame.bytes(), FRAME);
        assert_eq!(frame.as_ptr() == original, moves);
        assert_eq!(frame.retained_bytes(), limit);
        assert_eq!(reader.progress(), None);
        assert_eq!(reader.retained_bytes(), if moves { 0 } else { LIMIT });
    }
    Ok(())
}

#[test]
fn exact_layout_moves_small_bodies_with_only_the_wire_length_budget() -> Result<(), Error> {
    const SELECTED: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const OTHER: &[u8] = &[0, 9, 0, 100, 6, 7, 8, 9, 10];
    const LIMIT: usize = 64;
    const STORAGE: ReceiveStorage =
        ReceiveStorage::TransferSelected(&[ReceiveLayout::exact(MessageType::new(99))]);
    let bytes = [SELECTED, OTHER].concat();
    let mut reader =
        ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind_with_storage(bytes.as_slice(), STORAGE);
    let mut cx = Context::from_waker(Waker::noop());

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let original = reader.frame().ok_or(Error::NotReady)?.as_ptr();
    assert!(matches!(
        reader.try_take_frame(SELECTED.len() - 1),
        Err(Error::Capacity)
    ));
    assert_eq!(reader.frame(), Some(SELECTED));
    let retained = reader
        .try_take_frame(SELECTED.len())?
        .ok_or(Error::NotReady)?;
    assert_eq!(retained.as_ptr(), original);
    assert_eq!(retained.retained_bytes(), SELECTED.len());
    assert_eq!(reader.retained_bytes(), 0);

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let original = reader.frame().ok_or(Error::NotReady)?.as_ptr();
    let other = reader.try_take_frame(OTHER.len())?.ok_or(Error::NotReady)?;
    assert_ne!(other.as_ptr(), original);
    assert_eq!(other.bytes(), OTHER);
    assert_eq!(retained.bytes(), SELECTED);
    Ok(())
}

#[test]
fn selected_frames_reuse_the_same_capacity_with_a_different_extent() -> Result<(), Error> {
    const FIRST: &[u8] = &[0, 9, 0, 99, 1, 2, 3, 4, 5];
    const SECOND: &[u8] = &[0, 10, 0, 100, 6, 7, 8, 9, 10, 11];
    const HEADROOM: usize = 8;
    const LIMIT: usize = FIRST.len() + HEADROOM;
    const STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[
        ReceiveLayout::bounded(MessageType::new(99), HEADROOM, FIRST.len()),
        ReceiveLayout::bounded(MessageType::new(100), HEADROOM - 1, SECOND.len()),
    ]);
    let bytes = [FIRST, SECOND].concat();
    let mut reader =
        ReadBounds::new(HEADER_LEN..=LIMIT, LIMIT)?.bind_with_storage(bytes.as_slice(), STORAGE);
    let mut cx = Context::from_waker(Waker::noop());

    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let first = reader.frame().ok_or(Error::NotReady)?;
    assert_eq!(first, FIRST);
    let end = first.as_ptr_range().end;
    assert!(reader.release());

    assert!(matches!(
        reader.poll_read_bounded(&mut cx, || Err(FrameReadError::Allocation)),
        Poll::Ready(Ok(_))
    ));
    assert!(matches!(reader.poll_read(&mut cx), Poll::Ready(Ok(_))));
    let second = reader.frame().ok_or(Error::NotReady)?;
    assert_eq!(second, SECOND);
    assert_eq!(second.as_ptr_range().end, end);
    let moved = reader.try_take_frame(LIMIT)?.ok_or(Error::NotReady)?;
    assert_eq!(moved.as_ptr_range().end, end);
    assert_eq!(moved.retained_bytes(), LIMIT);
    assert_eq!(reader.retained_bytes(), 0);
    Ok(())
}

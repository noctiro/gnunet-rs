//! Exact original JOIN echo/write receipts, including duplicate canonical hashes
//! and callback order independent of actual native I/O completion order.
use super::*;
use gnunet_wire::official::{FrameBuffer, OwnedFrame};

fn framed_receive(
    bytes: &[u8],
    signer: &SecretKey,
    epoch: &Hash,
    flags: u32,
) -> Result<(Hash, OwnedFrame), Error> {
    let hash = gnunet_hash::hash512(&bytes[wire::envelope::SIGNATURE_LEN..]);
    let response = wire::Response::Receive {
        key: &ROOM,
        sender: &gnunet_hash::hash512(&signer.public_key()?),
        context: &[0; 64],
        hash: &hash,
        epoch,
        flags,
        message: wire::SensitiveBytes::new(bytes),
    };
    let mut frame = FrameBuffer::zeroed(response.encoded_len()?, 0)?;
    assert_eq!(response.encode(PROFILE, frame.bytes_mut())?, frame.len());
    Ok((hash, frame.freeze()))
}

struct Taken<'id> {
    operation: Operation<'id>,
    binding: Binding<'id>,
    frame: OwnedBytes,
}
impl Taken<'_> {
    fn message(&self) -> Result<&[u8], Error> {
        client_send(&self.frame, &ROOM)
    }
}
fn take<'id>(
    core: &mut Core<'id>,
    room: Room<'id>,
    key: &SecretKey,
    operation: Operation<'id>,
) -> Result<Taken<'id>, Error> {
    let Work::Sign { binding, .. } = core.take_work(room)?.ok_or(Fault::NotReady)? else {
        return Err(Fault::Conflict.into());
    };
    assert_eq!(binding.operation(), operation);
    complete_test_signature(core, binding, key, 100)?;
    let Work::Wire { binding, frame, .. } = core.take_work(room)?.ok_or(Fault::NotReady)? else {
        return Err(Fault::Conflict.into());
    };
    Ok(Taken {
        operation,
        binding,
        frame,
    })
}
fn hpke() -> Result<PublicKey, Error> {
    let mut public = [0; 36];
    crypto::EcdheSecret::from_bytes([72; 32])
        .public_key()
        .encode_hpke(&mut public)?;
    Ok(public)
}
fn write<'id>(core: &mut Core<'id>, original: &Taken<'id>) -> Result<(), Error> {
    core.write_progress(original.binding, original.frame.expose().len(), true)
}
fn reopen<'id>(
    core: &mut Core<'id>,
    room: Room<'id>,
    key: &SecretKey,
) -> Result<Source<'id>, Error> {
    let public = key.public_key()?;
    core.configure_reopen(room, public)?;
    let source = core.attach_source(
        room,
        SourceRole::Client,
        padding::Decode::Absent,
        Some(public),
    )?;
    core.create_submitted(source)?;
    core.on_notification(
        source,
        wire::Response::MemberId {
            key: &ROOM,
            id: &LOCAL,
            reset: 1,
        },
        100,
    )?;
    let operation = core.open(source, 10_000)?;
    assert_eq!(write_wire(core, room)?.operation(), operation);
    core.on_notification(
        source,
        wire::Response::Open(wire::Room {
            key: &ROOM,
            door: &[0; 32],
            previous: &[0; 64],
            epoch: &[0; 64],
        }),
        100,
    )?;
    core.retire_operation(operation)?;
    Ok(source)
}

#[test]
fn authenticated_join_echo_before_write_callback_waits_for_the_same_full_write() -> Result<(), Error>
{
    let local = identity(11)?;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Client, limits(), PROFILE)?;
    let (room, source) = open(&mut core, &local)?;
    let operation = core.prepare_join(source, hpke()?, 100, 10_000)?;
    let original = take(&mut core, room, &local, operation)?;
    let hash = *original.binding.message();
    notification(&mut core, source, &local, original.message()?, &hash, 8)?;
    drain(&mut core, room)?; // Semantic application alone cannot settle the write.
    assert!(!core.source_joined(source)?);
    assert!(!core.joined(room)?);
    assert!(!core.bootstrap_join_observed(source, operation)?);
    assert_eq!(core.operation_phase(operation)?, OperationPhase::Taken);
    let prefix = original.frame.expose().len() / 2;
    core.write_progress(original.binding, prefix, false)?;
    assert!(!core.bootstrap_join_observed(source, operation)?);
    core.write_progress(
        original.binding,
        original.frame.expose().len() - prefix,
        true,
    )?;
    assert_eq!(core.operation_phase(operation)?, OperationPhase::Complete);
    assert!(core.bootstrap_join_observed(source, operation)?);
    assert!(core.source_joined(source)?);
    assert!(core.joined(room)?);
    let node = core.rooms.get(source.room)?.history.get(
        core.rooms
            .get(source.room)?
            .find_node(&hash)
            .ok_or(Fault::NotReady)?,
    )?;
    assert!(!node.local_sent); // No historical/node observation was rewritten.
    core.retire_operation(operation)?;
    assert!(
        core.rooms
            .get(source.room)?
            .sources
            .get(source.slot)?
            .join_operation
            .is_none()
    );
    Ok(())
}

#[test]
fn receive_backpressure_keeps_history_and_pending_writes_unchanged() -> Result<(), Error> {
    let local = identity(11)?;
    let mut instance = Instance::new();
    let limits = Limits {
        events: 8,
        ..limits()
    };
    let mut core = Core::new(&mut instance, Mode::Client, limits, PROFILE)?;
    let (room, source) = open(&mut core, &local)?;
    let join = core.prepare_join(source, hpke()?, 100, 10_000)?;
    let original = take(&mut core, room, &local, join)?;
    write(&mut core, &original)?;
    let hash = *original.binding.message();
    let get = core.request_missing(source, hash, 100, 10_000)?;
    assert_eq!(write_wire(&mut core, room)?.operation(), get);
    while core.pop_event().is_some() {}

    let filler = Event::RoomChanged(room, RoomPhase::Open);
    for _ in 0..limits.events - 2 {
        core.event(filler)?;
    }
    let bytes = original.message()?;
    let (_, mut frame) = framed_receive(bytes, &local, &hash, 8)?;
    let allocation = frame.bytes().as_ptr();
    let charged = core.charged_bytes();
    assert_eq!(
        core.on_notification_frame(
            source,
            &mut frame,
            PROFILE,
            ClientLayout::same(PROFILE),
            100
        ),
        Err(Fault::WouldBlock.into())
    );
    assert_eq!(frame.bytes().as_ptr(), allocation);
    assert_eq!(
        frame.bytes(),
        framed_receive(bytes, &local, &hash, 8)?.1.bytes()
    );
    assert!(matches!(
        core.message(room, &hash),
        Err(Error::Protocol(Fault::NotFound))
    ));
    assert_eq!(core.charged_bytes(), charged);
    assert_eq!(core.operation_phase(get)?, OperationPhase::Written);
    assert_eq!(core.operation_phase(join)?, OperationPhase::Written);
    assert!(
        !core
            .rooms
            .get(room.slot)?
            .operations
            .get(join.slot)?
            .join_echo
    );

    assert!(matches!(core.pop_event(), Some(Event::RoomChanged(..))));
    core.on_notification_frame(
        source,
        &mut frame,
        PROFILE,
        ClientLayout::same(PROFILE),
        100,
    )?;
    assert!(frame.is_empty());
    let row = core.rooms.get(room.slot)?;
    let node = row
        .history
        .get(row.find_node(&hash).ok_or(Fault::NotFound)?)?;
    assert_eq!(node.payload_bytes(), bytes.len());
    assert!(core.bootstrap_join_observed(source, join)?);
    assert_eq!(core.operation_phase(get)?, OperationPhase::Complete);
    assert_eq!(core.rooms.get(room.slot)?.history.len(), 1);
    let charged = core.charged_bytes();
    // A true duplicate with no remaining wire completions needs no event space.
    assert_eq!(
        notification(&mut core, source, &local, bytes, &hash, 8)?,
        hash
    );
    assert_eq!(core.charged_bytes(), charged);

    for _ in 0..limits.events - 3 {
        assert!(matches!(core.pop_event(), Some(Event::RoomChanged(..))));
    }
    assert!(matches!(
        core.pop_event(),
        Some(Event::MessageChanged(r, h, MessagePhase::Ready)) if r == room && h == hash
    ));
    for operation in [get, join] {
        assert!(matches!(
            core.pop_event(),
            Some(Event::OperationChanged(op, OperationPhase::Complete)) if op == operation
        ));
    }
    assert!(core.pop_event().is_none());
    Ok(())
}

#[test]
fn receive_keeps_the_admitted_large_wire_allocation_and_charges_its_capacity() -> Result<(), Error>
{
    let local = identity(11)?;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Client, limits(), PROFILE)?;
    let (room, source) = open(&mut core, &local)?;
    let epoch = owned_join(&mut core, (room, source), &local, hpke()?)?;
    let original = signed(
        &local,
        &LOCAL,
        &epoch,
        Body::Text {
            text: Text::new(&[b'x'; 1024])?,
        },
        10,
    )?;
    let (hash, mut frame) = framed_receive(original.expose(), &local, &epoch, 0)?;
    let original_ptr = frame.bytes()[wire::RECV_PREFIX..].as_ptr();
    let retained = frame.retained_bytes();
    let layout = ClientLayout::same(PROFILE);
    let maximum = core.limits.total_bytes;
    let before = core.charged_bytes();
    core.limits.total_bytes = before + original.expose().len() - 1;
    assert_eq!(
        core.on_notification_frame(source, &mut frame, PROFILE, layout, 100),
        Err(Fault::Capacity.into())
    );
    assert_eq!(frame.bytes()[wire::RECV_PREFIX..].as_ptr(), original_ptr);
    assert_eq!(core.charged_bytes(), before);
    core.limits.total_bytes = maximum;
    core.on_notification_frame(source, &mut frame, PROFILE, layout, 100)?;
    assert!(frame.is_empty());

    let row = core.rooms.get(room.slot)?;
    let node = row
        .history
        .get(row.find_node(&hash).ok_or(Fault::NotFound)?)?;
    let current = node.original(&core.frames)?.ok_or(Fault::NotFound)?;
    assert_eq!(current, original.expose());
    assert_eq!(current.as_ptr(), original_ptr);
    assert_eq!(node.payload_bytes(), retained);

    let (_, mut duplicate) = framed_receive(original.expose(), &local, &epoch, 0)?;
    let original_ptr = duplicate.bytes().as_ptr();
    let before = core.charged_bytes();
    core.on_notification_frame(source, &mut duplicate, PROFILE, layout, 100)?;
    assert_eq!(duplicate.bytes().as_ptr(), original_ptr);
    assert_eq!(core.charged_bytes(), before);
    Ok(())
}

fn same_hash(echo_first: bool) -> Result<(), Error> {
    let local = identity(11)?;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Client, limits(), PROFILE)?;
    let (room, old_source) = open(&mut core, &local)?;
    let operation = core.prepare_join(old_source, hpke()?, 100, 10_000)?;
    let old = take(&mut core, room, &local, operation)?;
    write(&mut core, &old)?;
    let hash = *old.binding.message();
    notification(&mut core, old_source, &local, old.message()?, &hash, 8)?;
    drain(&mut core, room)?;
    assert!(core.source_joined(old_source)?);
    core.retire_operation(operation)?;
    core.source_cancelled(old_source)?;
    let source = reopen(&mut core, room, &local)?;
    assert_ne!(source, old_source);
    // An old signed notification has no new original JOIN owner to acknowledge.
    notification(&mut core, source, &local, old.message()?, &hash, 8)?;
    assert!(!core.source_joined(source)?);
    let operation = core.prepare_join(source, hpke()?, 100, 10_000)?;
    // A replay before even taking the new wire owner is not its echo receipt.
    notification(&mut core, source, &local, old.message()?, &hash, 8)?;
    let original = take(&mut core, room, &local, operation)?;
    assert_eq!(original.message()?, old.message()?);
    assert_eq!(*original.binding.message(), hash);
    assert_ne!(original.operation, old.operation);
    if echo_first {
        notification(&mut core, source, &local, original.message()?, &hash, 8)?;
        assert!(!core.bootstrap_join_observed(source, operation)?);
        assert!(!core.source_joined(source)?);
        write(&mut core, &original)?;
    } else {
        write(&mut core, &original)?;
        assert!(!core.bootstrap_join_observed(source, operation)?);
        assert!(!core.source_joined(source)?);
        notification(&mut core, source, &local, original.message()?, &hash, 8)?;
    }
    assert!(core.bootstrap_join_observed(source, operation)?);
    assert!(core.source_joined(source)?);
    let node = core.rooms.get(source.room)?.history.get(
        core.rooms
            .get(source.room)?
            .find_node(&hash)
            .ok_or(Fault::NotReady)?,
    )?;
    assert_eq!(core.message(room, &hash)?.origin().live(), Some(old_source));
    assert!(node.local_sent);
    core.retire_operation(operation)?;
    core.source_cancelled(source)?;
    assert!(core.write_progress(original.binding, 0, true).is_err());
    assert!(core.bootstrap_join_observed(source, operation).is_err());
    Ok(())
}
#[test]
fn fresh_same_hash_join_needs_its_own_write_and_echo_without_provenance_rebind() -> Result<(), Error>
{
    same_hash(false)
}
#[test]
fn fresh_same_hash_join_also_handles_echo_before_its_write_callback() -> Result<(), Error> {
    same_hash(true)
}

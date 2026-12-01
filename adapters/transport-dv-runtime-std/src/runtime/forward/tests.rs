//! Owned opaque packet/metadata fixtures. These use Engine-minted queue leases
//! but no PILS Identity, crypto grant, native output, FC receipt or remote DONE.
use super::*;
use crate::runtime::test_queues::{LOCAL, TestQueues, peer};

fn check(condition: bool) -> Result<(), Protocol> {
    if condition {
        Ok(())
    } else {
        Err(Protocol::Conflict)
    }
}
fn token(instance: &Instance) -> Result<Token<'_>, Protocol> {
    Ok(Token {
        domain: instance,
        serial: instance.next()?,
    })
}
fn neighbour<'id>(
    instance: &'id Instance,
    direct: DirectQueue,
) -> Result<Neighbour<'id>, Protocol> {
    Ok(Neighbour {
        token: token(instance)?,
        direct,
        reverse: true,
    })
}
fn links(instance: &Instance, next: u8) -> Result<(Neighbour<'_>, Neighbours<'_>), Protocol> {
    let mut queues = TestQueues::new()?;
    let incoming = neighbour(instance, queues.add(2, 7)?)?;
    let mut neighbours = Neighbours::new(instance, 1)?;
    neighbours.attach(queues.add(next, 8)?, true)?;
    Ok((incoming, neighbours))
}
fn input<'id>(
    instance: &'id Instance,
    incoming: Neighbour<'id>,
    origin: u8,
) -> Result<InputRow<'id, 'id, 'id, 'id, u8>, Protocol> {
    let mut bytes = FrameBuffer::zeroed(dv::BOX_PREFIX + 64 + dv::PAYLOAD_PREFIX + 4, 64)?;
    dv::BoxHeader {
        without_fc: false,
        encapsulation: [0x21; 32],
        nonce: [origin; 24],
        mac: [0x43; 16],
    }
    .encode(
        &[peer(3), peer(4)],
        &[0x65; dv::PAYLOAD_PREFIX + 4],
        &mut bytes,
    )?;
    Ok(InputRow {
        token: token(instance)?,
        neighbour: incoming,
        origin: Some(origin),
        bytes,
        received: std::time::Instant::now(),
        bounds: Bound {
            until: 100,
            hard: Instant::now()
                .checked_add(std::time::Duration::from_secs(30))
                .ok_or(Protocol::Overflow)?,
        },
        state: InputState::Box,
        forwards: 0,
        planning: true,
        disposition: Disposition::Dropped,
        debt: None,
    })
}

#[test]
fn forwarding_moves_one_allocation_and_retains_the_original_parent() -> Result<(), Protocol> {
    let instance = Instance::new();
    let (incoming, neighbours) = links(&instance, 3)?;
    let next = neighbours.first(peer(3)).ok_or(Protocol::NotFound)?;
    let mut row = input(&instance, incoming.clone(), 9)?;
    // Deliberately retain a real unused allocation tail: route removal must
    // not return that still-live capacity as new byte-pool credit.
    let mut backing = copy(&row.bytes)?;
    backing
        .try_reserve_exact(37)
        .map_err(|_| Protocol::Capacity)?;
    row.bytes = backing.into();
    check(row.bytes.retained_bytes() > row.bytes.len())?;
    let original = copy(&row.bytes)?;
    let ciphertext = dv::BoxPacket::decode(&row.bytes)?.ciphertext().as_ptr();
    let capacity = row.bytes.retained_bytes();
    let received = row.received;
    let parent = row.token;
    let budget = row.bounds.budget();
    let mut outputs = Outputs::new(&instance, 1)?;
    check(matches!(
        row.failure(
            outputs.as_slice(),
            budget,
            budget.until,
            Instant::now(),
            None
        )
        .state,
        FailureState::Input {
            forwarding_child: None,
            ..
        }
    ))?;
    let output = start(&mut row, &mut outputs, &neighbours, &instance, LOCAL, 1)?
        .ok_or(Protocol::NotReady)?;
    let child = outputs.iter().next().ok_or(Protocol::NotFound)?;
    check(child.token == output && child.parent() == Some(parent) && &child.neighbour == next)?;
    check(child.bytes.retained_bytes() == capacity && row.bytes.retained_bytes() == 0)?;
    check(child.bytes.len() == original.len() - 32 && child.bytes[12..86] == original[12..86])?;
    let packet = dv::BoxPacket::decode(&child.bytes)?;
    check(packet.hop_count() == 1 && packet.hop(0)? == peer(4))?;
    check(
        packet.ciphertext() == [0x65; dv::PAYLOAD_PREFIX + 4]
            && packet.ciphertext().as_ptr() == ciphertext,
    )?;
    check(row.origin == Some(9) && row.neighbour == incoming && row.received == received)?;
    check(row.bounds.until == budget.until.as_micros() && row.bounds.hard == budget.hard)?;
    check(child.bounds.until == row.bounds.until && child.bounds.hard == row.bounds.hard)?;
    check(matches!(row.state, InputState::Forwarding) && row.forwards == 1 && !row.planning)?;
    check(
        child.origin().is_none()
            && !child.queued
            && !child.exposed
            && child.state.outcome().is_none(),
    )?;
    // Use the same production pre-cancellation snapshot over the actual owned
    // rows. The test supplies only budget metadata, no ready PILS identity.
    let snapshot = row.failure(
        outputs.as_slice(),
        budget,
        budget.until,
        Instant::now(),
        None,
    );
    let FailureState::Input {
        forwarding_child: Some(forwarded),
        ..
    } = snapshot.state
    else {
        return Err(Protocol::NotFound);
    };
    check(forwarded.token == output && forwarded.phase == OutputPhase::Ready)?;
    check(!forwarded.queued && !forwarded.exposed && forwarded.outcome.is_none())?;
    check(forwarded.budget.until == budget.until && forwarded.budget.hard == budget.hard)?;
    // A missing match is diagnostic uncertainty; it cannot turn the same
    // original failure into a fabricated child result or an API refusal.
    check(matches!(
        row.failure(&[], budget, budget.until, Instant::now(), None)
            .state,
        FailureState::Input {
            forwarding_child: None,
            ..
        }
    ))?;
    // The output has never been exposed/admitted. Canceling this original
    // unadmitted child is an actual local Unsent fact, not a native success.
    check(!row.child_finished(WriteOutcome::Unsent))?;
    check(matches!(row.state, InputState::Finished) && row.forwards == 0)?;
    check(matches!(
        row.failure(
            outputs.as_slice(),
            budget,
            budget.until,
            Instant::now(),
            None
        )
        .state,
        FailureState::Input {
            forwarding_child: None,
            ..
        }
    ))?;
    // The copied pre-cancel facts remain Ready/unknown, without a new receipt.
    check(forwarded.phase == OutputPhase::Ready && forwarded.outcome.is_none())?;
    check(row.origin == Some(9) && row.disposition == Disposition::Forwarded(WriteOutcome::Unsent))
}

#[test]
fn full_output_slot_preserves_input_and_only_real_release_retries_it() -> Result<(), Protocol> {
    let instance = Instance::new();
    let (incoming, neighbours) = links(&instance, 3)?;
    let mut first = input(&instance, incoming.clone(), 8)?;
    let mut blocked = input(&instance, incoming, 9)?;
    let original = copy(&blocked.bytes)?;
    let pointer = blocked.bytes.as_ptr();
    let capacity = blocked.bytes.retained_bytes();
    let parent = blocked.token;
    let received = blocked.received;
    let budget = blocked.bounds.budget();
    let mut outputs = Outputs::new(&instance, 1)?;
    let first_output = start(&mut first, &mut outputs, &neighbours, &instance, LOCAL, 1)?
        .ok_or(Protocol::NotReady)?;
    let mut scan = InputScan::default();
    scan.begin(1);
    scan.take().ok_or(Protocol::NotFound)?;
    check(!scan.pending())?;
    for now in 2..10 {
        check(
            start(
                &mut blocked,
                &mut outputs,
                &neighbours,
                &instance,
                LOCAL,
                now,
            )?
            .is_none(),
        )?;
        check(
            blocked.bytes.bytes() == original
                && blocked.bytes.as_ptr() == pointer
                && blocked.bytes.retained_bytes() == capacity,
        )?;
        check(outputs.len() == 1 && !scan.pending())?;
        check(
            blocked.token == parent && blocked.origin == Some(9) && blocked.received == received,
        )?;
        check(
            blocked.bounds.until == budget.until.as_micros() && blocked.bounds.hard == budget.hard,
        )?;
        check(
            matches!(blocked.state, InputState::Box) && blocked.forwards == 0 && blocked.planning,
        )?;
    }
    // Retire the provably unadmitted child locally, then remove its actual
    // metadata slot. This is the same parent join used by finish_output.
    check(!first.child_finished(WriteOutcome::Unsent))?;
    check(!outputs[0].queued && !outputs[0].exposed && outputs[0].parent() == Some(first.token))?;
    outputs.finish(0, WriteOutcome::Unsent);
    let retired = outputs
        .try_take(first_output, Ok::<_, (Protocol, _)>)
        .map_err(|_| Protocol::Conflict)??;
    check(retired.outcome == WriteOutcome::Unsent)?;
    scan.changed(1);
    scan.take().ok_or(Protocol::NotFound)?;
    let output = start(
        &mut blocked,
        &mut outputs,
        &neighbours,
        &instance,
        LOCAL,
        10,
    )?
    .ok_or(Protocol::NotReady)?;
    let child = outputs.iter().next().ok_or(Protocol::NotFound)?;
    check(
        child.token == output
            && child.parent() == Some(parent)
            && child.bytes.as_ptr() == pointer.wrapping_add(32),
    )?;
    // Repeated refusals consumed no hidden output IDs either.
    check(
        output.serial
            == first_output
                .serial
                .checked_add(1)
                .ok_or(Protocol::Overflow)?,
    )?;
    check(child.bounds.until == budget.until.as_micros() && child.bounds.hard == budget.hard)?;
    check(
        blocked.origin == Some(9)
            && blocked.forwards == 1
            && matches!(blocked.state, InputState::Forwarding),
    )?;
    check(!scan.pending())
}

#[test]
fn refusal_preserves_the_forwarded_packet_until_staging_owns_it() -> Result<(), Protocol> {
    let instance = Instance::new();
    let (incoming, neighbours) = links(&instance, 3)?;
    let mut row = input(&instance, incoming, 9)?;
    let capacity = row.bytes.retained_bytes();
    let mut packet_bytes = PacketBytes::new(capacity);
    row.bytes = packet_bytes.retain(row.bytes);
    let mut outputs = Outputs::new(&instance, 1)?;
    let token = start(&mut row, &mut outputs, &neighbours, &instance, LOCAL, 1)?
        .ok_or(Protocol::NotReady)?;
    let child = &mut outputs[0];
    let wire = copy(&child.bytes)?;
    let pointer = child.bytes.as_ptr();
    let budget = row.bounds.budget();
    check(
        child.try_stage(&mut packet_bytes, |offer| {
            check(offer.frame.bytes().as_ptr() == pointer)?;
            Err::<(), _>(Protocol::Capacity)
        })? == Err(Protocol::Capacity),
    )?;
    check(child.progress() == OutputProgress::Ready && child.bytes.bytes() == wire)?;
    check(packet_bytes.room() == 0)?;

    let prefix = gnunet_transport::communicator::SEND_PREFIX_LEN;
    let staged = child.try_stage(&mut packet_bytes, |mut offer| {
        check(offer.token == token && offer.frame.bytes().as_ptr() == pointer)?;
        check(offer.budget.hard == budget.hard && offer.budget.until == budget.until)?;
        offer
            .frame
            .take_buffer_with_prefix(prefix, capacity)
            .ok_or(Protocol::Capacity)
    })??;
    let body = staged.get(prefix..).ok_or(Protocol::Truncated)?;
    check(body.as_ptr() == pointer && body == wire && staged.retained_bytes() == capacity)?;
    check(child.bytes.retained_bytes() == 0 && child.progress() == OutputProgress::Staged)?;
    check(packet_bytes.room() == capacity)?;
    check(!child.queued && !child.exposed && child.parent() == Some(row.token))?;
    check(child.try_stage(&mut packet_bytes, |_| Ok::<_, Protocol>(())) == Err(Protocol::NotReady))
}

#[test]
fn stopping_input_releases_capacity_while_its_origin_is_retained() -> Result<(), Protocol> {
    let instance = Instance::new();
    let incoming = neighbour(&instance, TestQueues::new()?.add(2, 7)?)?;
    let mut row = input(&instance, incoming, 9)?;
    let token = row.token;
    let limit = row.bytes.retained_bytes();
    let mut packet_bytes = PacketBytes::new(limit);
    row.bytes = packet_bytes.retain(row.bytes);
    check(packet_bytes.room() == 0)?;

    let previous = row.finish(&mut packet_bytes, Disposition::Dropped);
    check(matches!(previous, InputState::Box))?;
    check(packet_bytes.room() == limit && row.bytes.is_empty())?;
    check(row.origin == Some(9) && row.token == token && matches!(row.state, InputState::Finished))
}

#[test]
fn original_deadline_and_invalid_layout_preserve_the_received_body() -> Result<(), Protocol> {
    let instance = Instance::new();
    let (incoming, neighbours) = links(&instance, 4)?;
    let mut row = input(&instance, incoming, 9)?;
    let mut outputs = Outputs::new(&instance, 1)?;
    let original = copy(&row.bytes)?;
    let serial = token(&instance)?.serial;
    check(
        start(&mut row, &mut outputs, &neighbours, &instance, LOCAL, 100)
            == Err(Protocol::Deadline),
    )?;
    check(row.bytes.bytes() == original && outputs.is_empty())?;
    check(token(&instance)?.serial == serial.checked_add(1).ok_or(Protocol::Overflow)?)?;
    // A larger opaque ciphertext makes the existing traversal counter legal,
    // but forwarding through two more entries would exceed MAX_HOPS.
    row.bytes = FrameBuffer::zeroed(dv::BOX_PREFIX + 64 + 600, 0)?;
    dv::BoxHeader {
        without_fc: false,
        encapsulation: [0x21; 32],
        nonce: [9; 24],
        mac: [0x43; 16],
    }
    .encode(&[peer(3), peer(4)], &[0x65; 600], &mut row.bytes)?;
    row.bytes[8..10].copy_from_slice(&15u16.to_be_bytes());
    let original = copy(&row.bytes)?;
    check(
        start(&mut row, &mut outputs, &neighbours, &instance, LOCAL, 1) == Err(Protocol::TooLarge),
    )?;
    check(row.bytes.bytes() == original && row.origin == Some(9) && outputs.is_empty())?;
    check(matches!(row.state, InputState::Box) && row.forwards == 0 && row.planning)
}

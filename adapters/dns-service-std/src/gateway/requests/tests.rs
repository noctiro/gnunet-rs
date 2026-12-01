#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert original request and permit ownership across hard expiry and reuse"
)]

use super::*;
use crate::{
    core::{Destination, Instance, Limits, Source, Work},
    packet,
    packet_source::OriginalInput,
};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_vpn::packet::{self as raw, Address};
use std::time::Duration;

const DNS: [u8; 12] = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub(in crate::gateway) fn query_input() -> Result<OriginalInput, Fault> {
    let mut udp = [0; 8 + DNS.len()];
    udp[..2].copy_from_slice(&53000_u16.to_be_bytes());
    udp[2..4].copy_from_slice(&53_u16.to_be_bytes());
    udp[8..].copy_from_slice(&DNS);
    let mut bytes = [0; 20 + 8 + DNS.len()];
    let len = raw::build(
        Address::V4([192, 0, 2, 1]),
        Address::V4([192, 0, 2, 53]),
        raw::UDP,
        &udp,
        &mut bytes,
    )?;
    let mut frame = [0; 64];
    let len = packet::encode_helper(&bytes[..len], &mut frame)?;
    OriginalInput::from_helper(OwnedFrame::copy_from(&frame[..len])?).map_err(|e| e.reason)
}

fn admit<'id>(
    requests: &mut Requests<'id>,
    engine: &mut Engine<'id>,
    source: Source<'id>,
    hard: Instant,
) -> Result<Request<'id>, Fault> {
    requests
        .admit(engine, source, query_input()?, 1, 100, hard)
        .map_err(|e| e.reason)
}

#[test]
fn expiry_disarms_due_rows_without_retiring_output_or_resolver_debt() -> Result<(), Fault> {
    let instance = Instance::new();
    let mut engine = Engine::new(&instance, Limits::default())?;
    let source = engine.attach_source()?;
    let mut requests = Requests::new(3)?;
    let start = Instant::now();
    let due = start + Duration::from_secs(1);
    let future = start + Duration::from_secs(5);
    let later = admit(&mut requests, &mut engine, source, future)?;
    let pending = admit(&mut requests, &mut engine, source, due)?;
    let resolving = admit(&mut requests, &mut engine, source, due)?;
    assert_eq!(requests.next_hard(), Some(due));
    assert_eq!(engine.next_work(resolving)?, Work::Resolve(resolving));
    let resolving_job = engine.resolving(resolving)?;
    assert_eq!(engine.next_work(pending)?, Work::Resolve(pending));
    let job = engine.resolving(pending)?;
    let mut answer = DNS;
    answer[2] |= 0x80;
    engine.resolved(job, &answer)?;
    assert_eq!(
        engine.next_work(pending)?,
        Work::Source {
            request: pending,
            source
        }
    );
    let effect = engine.prepare_source(pending)?.effect();
    let _permit = requests
        .get_mut(pending)
        .and_then(Span::take_permit)
        .ok_or(Fault::Conflict)?;
    engine.queued(effect)?;
    engine.exposed(effect)?;

    requests.expire(&mut engine, start)?;
    assert_eq!(engine.next_work(pending), Err(Fault::WouldBlock));
    requests.expire(&mut engine, due)?;
    assert_eq!(requests.next_hard(), Some(future));
    assert_eq!(
        engine.next_work(pending)?,
        Work::Close(Destination::Source(source))
    );
    assert_eq!(engine.next_work(resolving)?, Work::Cancel(resolving_job));
    assert_eq!(engine.next_work(later)?, Work::Resolve(later));
    assert!(requests.is_full());
    assert_eq!(engine.retire(pending), Err(Fault::WouldBlock));
    assert_eq!(engine.retire(resolving), Err(Fault::WouldBlock));
    assert!(
        requests
            .get_mut(resolving)
            .is_some_and(|span| span.permit().is_some())
    );

    engine.source_stopped(effect)?;
    engine.retire(pending)?;
    requests.remove(pending);
    engine.resolve_stopped(resolving_job)?;
    engine.retire(resolving)?;
    requests.remove(resolving);
    assert_eq!(requests.next_hard(), Some(future));
    requests.expire(&mut engine, future)?;
    assert_eq!(requests.next_hard(), None);
    assert_eq!(engine.next_work(later)?, Work::Retire(later));
    Ok(())
}

#[test]
fn capacity_preflight_and_slot_reuse_keep_the_original_permit() -> Result<(), Fault> {
    let instance = Instance::new();
    let mut engine = Engine::new(&instance, Limits::default())?;
    let source = engine.attach_source()?;
    let mut requests = Requests::new(1)?;
    let hard = Instant::now() + Duration::from_secs(2);
    let original = admit(&mut requests, &mut engine, source, hard)?;
    assert_eq!(
        admit(&mut requests, &mut engine, source, hard),
        Err(Fault::Capacity)
    );
    assert_eq!(engine.requests().count(), 1);
    engine.abort(original)?;
    engine.retire(original)?;
    requests.remove(original);
    assert_eq!(requests.next_hard(), None);

    let replacement = admit(&mut requests, &mut engine, source, hard)?;
    assert_eq!(replacement.slot_index(), original.slot_index());
    assert!(requests.get_mut(original).is_none());
    requests.remove(original);
    assert_eq!(requests.next_hard(), Some(hard));
    let span = requests.get_mut(replacement).ok_or(Fault::Conflict)?;
    let permit = span.take_permit().ok_or(Fault::Conflict)?;
    assert_eq!(span.request(), replacement);
    assert!(span.take_permit().is_none());
    span.restore_permit(permit)?;
    assert_eq!(span.permit().map(ReplyPermit::request), Some(replacement));
    assert_eq!(engine.payload(replacement)?, DNS);
    Ok(())
}

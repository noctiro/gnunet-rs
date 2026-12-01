//! Exercise effect ownership with the host's initially empty lookup and effect backing.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Compare the exact effects and ownership before and after allocation and backpressure"
)]

use gnunet_client::resolver::{Request, WireId};
use gnunet_resolver_host::storage::{Geometry, Store};
use gnunet_resolver_service_core::{
    owner::{ClientId, DNS_TIMEOUT, Effect, LookupId, Payload, Resolver, Scratch, SystemAnswer},
    storage::Limits,
};
use gnunet_types::{Error, MonoInstant};
use std::net::Ipv4Addr;

const LIMITS: Limits = Limits {
    max_name_bytes: 255,
    max_record_bytes: 65535,
    cname_hops: 4,
};

fn stores(effects: usize) -> Result<[Store; 2], Error> {
    let geometry = Geometry {
        effects,
        ..Geometry::default()
    };
    Ok([Store::new_system(geometry)?, Store::new_system(geometry)?])
}

fn start<'storage>(
    owner: &mut Resolver<'storage>,
    scratch: &mut Scratch<'storage>,
    client: ClientId,
    wire: u32,
    now: u64,
) -> Result<LookupId, Error> {
    owner
        .request_system(
            scratch,
            client,
            Request::reverse(WireId::from_native(wire), Ipv4Addr::LOCALHOST.into()),
            MonoInstant(now),
        )?
        .ok_or(Error::NotReady)
}

fn output(owner: &mut Resolver<'_>, wire: u32, payload: Payload<'_>) -> Result<(), Error> {
    let ticket = owner.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::Output(out) = owner.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(out.wire_id, WireId::from_native(wire));
    assert_eq!(out.payload, payload);
    owner.release_effect(ticket)
}

#[test]
fn oversized_reply_preserves_held_start_and_pending_order() -> Result<(), Error> {
    let [mut live, mut stage] = stores(3)?;
    let mut owner = Resolver::new(live.buffers(), LIMITS, 1)?;
    let mut scratch = owner.make_scratch(stage.buffers())?;
    let client = owner.connect()?;
    let first = start(&mut owner, &mut scratch, client, 1, 0)?;
    let held = owner.take_effect()?.ok_or(Error::NotReady)?;
    owner.system_admitted(first)?;
    let second = start(&mut owner, &mut scratch, client, 2, 1)?;
    owner.copy_logical_state_to(&mut scratch)?;

    let names: [&[u8]; 2] = [b"one.example", b"two.example"];
    let answers = names.map(SystemAnswer::Name);
    assert_eq!(
        owner.system_result(&mut scratch, first, answers),
        Err(Error::Capacity)
    );
    assert!(owner == scratch);
    assert_eq!(owner.take_effect()?, Some(held));
    owner.release_effect(held)?;
    let ticket = owner.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(
        owner.effect(ticket)?,
        Effect::StartSystemQuery(query) if query.lookup == second
    ));
    owner.system_admitted(second)?;
    owner.release_effect(ticket)?;
    owner.system_result(&mut scratch, first, answers)?;

    assert_eq!(
        start(&mut owner, &mut scratch, client, 3, 2),
        Err(Error::Capacity)
    );
    let due = MonoInstant(1 + DNS_TIMEOUT);
    assert_eq!(owner.tick(&mut scratch, due), Err(Error::Capacity));
    assert_eq!(owner.pending_cleanups(), 0);
    assert!(owner.take_effect_with_output(|_| false)?.is_none());

    output(&mut owner, 1, Payload::Hostname(names[0]))?;
    assert_eq!(owner.tick(&mut scratch, due)?, 1);
    let cancel = owner
        .take_effect_with_output(|_| false)?
        .ok_or(Error::NotReady)?;
    assert_eq!(owner.effect(cancel)?, Effect::CancelSystemQuery(second));
    owner.release_effect(cancel)?;
    output(&mut owner, 1, Payload::Hostname(names[1]))?;
    output(&mut owner, 1, Payload::End)?;
    output(&mut owner, 2, Payload::End)?;
    assert_eq!((owner.effect_count(), owner.lookup_count()), (0, 0));
    Ok(())
}

#[test]
fn queued_deadline_moves_end_behind_surviving_start_at_capacity() -> Result<(), Error> {
    let [mut live, mut stage] = stores(2)?;
    let mut owner = Resolver::new(live.buffers(), LIMITS, 1)?;
    let mut scratch = owner.make_scratch(stage.buffers())?;
    let client = owner.connect()?;
    let first = start(&mut owner, &mut scratch, client, 1, 0)?;
    let second = start(&mut owner, &mut scratch, client, 2, 1)?;

    assert_eq!(owner.tick(&mut scratch, MonoInstant(DNS_TIMEOUT))?, 1);
    assert!(!owner.owns_lookup(first));
    assert_eq!(owner.effect_count(), 2);
    let ticket = owner.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(
        owner.effect(ticket)?,
        Effect::StartSystemQuery(query) if query.lookup == second
    ));
    owner.system_unavailable(&mut scratch, second)?;
    output(&mut owner, 1, Payload::End)?;
    output(&mut owner, 2, Payload::End)?;
    assert!(owner.take_effect()?.is_none());
    Ok(())
}

#[test]
fn growing_lookup_backing_preserves_leases_snapshot_and_deadline_order() -> Result<(), Error> {
    let geometry = Geometry {
        lookups: 3,
        effects: 8,
        ..Geometry::default()
    };
    let mut live = Store::new_system(geometry)?;
    let mut stage = Store::new_system(geometry)?;
    let mut owner = Resolver::new(live.buffers(), LIMITS, 1)?;
    let mut scratch = owner.make_scratch(stage.buffers())?;
    let client = owner.connect()?;
    let held_lookup = start(&mut owner, &mut scratch, client, 1, 20)?;
    let held = owner.take_effect()?.ok_or(Error::NotReady)?;
    let first = start(&mut owner, &mut scratch, client, 2, 10)?;
    let second = start(&mut owner, &mut scratch, client, 3, 10)?;
    let due = MonoInstant(DNS_TIMEOUT + 10);

    assert_eq!(owner.next_wakeup(), Some(due));
    assert!(matches!(
        owner.effect(held)?,
        Effect::StartSystemQuery(query) if query.lookup == held_lookup
    ));
    owner.copy_logical_state_to(&mut scratch)?;
    assert_eq!(
        start(&mut owner, &mut scratch, client, 4, 10),
        Err(Error::Capacity)
    );
    assert!(owner == scratch);

    owner.system_admitted(held_lookup)?;
    owner.release_effect(held)?;
    assert_eq!(owner.tick(&mut scratch, due)?, 1);
    assert_eq!(owner.lookup_deadline(first), Err(Error::StaleGeneration));
    let replacement = start(&mut owner, &mut scratch, client, 4, 10)?;
    assert_eq!(replacement.resource_id().index, first.resource_id().index);
    assert_ne!(
        replacement.resource_id().generation,
        first.resource_id().generation
    );
    assert_eq!(owner.tick(&mut scratch, due)?, 1);
    assert!(!owner.owns_lookup(second));
    assert!(owner.owns_lookup(replacement));
    assert_eq!(owner.tick(&mut scratch, due)?, 1);
    assert_eq!(owner.next_wakeup(), Some(MonoInstant(DNS_TIMEOUT + 20)));
    for wire in [2, 3, 4] {
        output(&mut owner, wire, Payload::End)?;
    }
    owner.disconnect(client)?;
    let cancellation = owner.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(
        owner.effect(cancellation)?,
        Effect::CancelSystemQuery(held_lookup)
    );
    owner.release_effect(cancellation)?;
    Ok(())
}

//! Connection generation and request retirement for both storage backings.

#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert the same connection ownership contract for both storage backings"
)]

use gnunet_types::{AbsoluteTime, Error};
use gnunet_vpn::{
    Address, ClientSlot, Engine, FlowSlot, IndexedStorage, Instance, LeaseSlot, Limits, Outcome,
    PacketSlot, RequestSlot, RequestStorage, Storage, WireRequest,
};

fn input(id: u8) -> WireRequest {
    WireRequest::Internet {
        reserved: 0,
        expires: 2,
        result_af: 0,
        destination: Address::V4([192, 0, 2, 1]),
        request_id: [id; 8],
    }
}

fn exercise(requests: RequestStorage<'_>) -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::new(); 2];
    let mut leases = [LeaseSlot::new()];
    let mut flows = [FlowSlot::new()];
    let mut lease_order = [0];
    let mut flow_order = [0];
    let mut bytes = [0; 1284];
    let mut packets = [PacketSlot::new(&mut bytes)];
    let mut engine = Engine::new(
        &mut instance,
        Storage {
            clients: &mut clients,
            requests,
            leases: IndexedStorage::new(&mut leases, &mut lease_order)?,
            flows: IndexedStorage::new(&mut flows, &mut flow_order)?,
            packets: &mut packets,
        },
        Limits {
            packet_bytes: 1280,
            ..Limits::default()
        },
    )?;
    let now = AbsoluteTime::from_micros(1);
    let a = engine.attach_client()?;
    let b = engine.attach_client()?;
    let first = engine.redirect(a, input(1), now)?;
    let other = engine.redirect(b, input(1), now)?;
    let middle = engine.redirect(a, input(2), now)?;
    let last = engine.redirect(a, input(3), now)?;
    assert_eq!(engine.redirect(a, input(1), now), Err(Error::Conflict));
    assert_eq!(engine.redirect(b, input(2), now), Err(Error::Capacity));
    assert_eq!(engine.retire_request(first), Err(Error::WouldBlock));

    engine.cancel_request(middle)?;
    engine.cancel_request(middle)?;
    assert_eq!(engine.settled_request(a)?, Some(middle));
    assert_eq!(engine.settled_request(b)?, None);
    engine.retire_request(middle)?;
    assert_eq!(engine.settled_request(a)?, None);
    let appended = engine.redirect(a, input(4), now)?;
    assert_eq!(
        engine.request_info(middle).err(),
        Some(Error::StaleGeneration)
    );
    let effect = engine.prepare_client(a)?.ok_or(Error::NotReady)?.effect;
    assert_eq!(effect.request(), Some(first));
    engine.queued(effect)?;
    engine.exposed(effect)?;
    {
        let mut loss = engine.client_lost(a, Error::Io)?;
        assert_eq!(loss.report().outputs, 3);
        assert_eq!(loss.report().exposed, 1);
        let (request, info) = loss.retire_next()?.ok_or(Error::NotReady)?;
        assert_eq!(request, first);
        assert_eq!(
            info.outcome,
            Outcome::Lost {
                queued: true,
                exposed: true,
                reason: Error::Io,
            }
        );
        let (request, _) = loss.retire_next()?.ok_or(Error::NotReady)?;
        assert_eq!(
            request, last,
            "removing the middle must preserve admission order"
        );
    }

    let replacement = engine.attach_client()?;
    assert_ne!(replacement, a);
    assert_eq!(engine.prepare_client(a).err(), Some(Error::StaleGeneration));
    assert_eq!(engine.written(effect), Err(Error::StaleGeneration));
    let reply = engine.redirect(replacement, input(4), now)?;
    assert_eq!(engine.request_client(appended)?, a);
    assert_eq!(engine.request_client(reply)?, replacement);
    engine.retire_request(appended)?;
    assert_eq!(engine.settled_request(replacement)?, None);

    let effect = engine.prepare_client(b)?.ok_or(Error::NotReady)?.effect;
    assert_eq!(effect.request(), Some(other));
    engine.cancel_request(other)?;
    assert_eq!(engine.can_queue(effect), Err(Error::Closed));
    engine.reject_prepared(effect)?;
    assert_eq!(engine.settled_request(b)?, Some(other));
    engine.retire_request(other)?;

    let declined = engine
        .prepare_client(replacement)?
        .ok_or(Error::NotReady)?
        .effect;
    engine.reject_prepared(declined)?;
    let effect = engine
        .prepare_client(replacement)?
        .ok_or(Error::NotReady)?
        .effect;
    assert_eq!(effect.request(), Some(reply));
    assert_eq!(engine.queued(declined), Err(Error::StaleGeneration));
    engine.queued(effect)?;
    engine.exposed(effect)?;
    engine.written(effect)?;
    assert_eq!(engine.settled_request(replacement)?, Some(reply));
    engine.retire_request(reply)?;
    assert_eq!(engine.requests().count(), 0);
    Ok(())
}

#[test]
fn fixed_request_storage_preserves_original_connections() -> Result<(), Error> {
    let mut slots = [const { RequestSlot::new() }; 4];
    exercise(RequestStorage::fixed(&mut slots)?)
}

#[cfg(feature = "alloc")]
#[test]
fn growing_request_storage_preserves_original_connections() -> Result<(), Error> {
    exercise(RequestStorage::growing(4)?)
}

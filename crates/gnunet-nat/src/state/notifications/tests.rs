use crate::{
    Error,
    address::SocketAddress,
    state::{
        Advertised, Core, Event, EventKind, Limits, Options, ProviderKind, RegistrationInput,
        Source,
    },
};
use gnunet_wire::official::nat::{ADDRESSES, AddressClass, REVERSAL};

const LOCAL: [u8; 4] = [10, 0, 0, 1];
const REMOTE: [u8; 4] = [203, 0, 113, 1];

fn register(core: &mut Core, one_shots: bool) -> Result<Source, Error> {
    let source = core.source_attached()?;
    core.register(
        source,
        RegistrationInput {
            flags: if one_shots {
                ADDRESSES | REVERSAL
            } else {
                ADDRESSES
            },
            protocol: 6,
            section: b"test",
            bindings: &[SocketAddress::V4 {
                ip: LOCAL,
                port: 42,
            }],
            options: Options {
                enable_upnp: one_shots,
                ..Options::default()
            },
        },
        0,
    )?;
    Ok(source)
}

fn observed(ip: [u8; 4], port: u16) -> Advertised {
    Advertised {
        address: SocketAddress::V4 { ip, port },
        class: AddressClass::LAN,
    }
}

fn change(added: bool, ip: [u8; 4]) -> EventKind {
    EventKind::AddressChange {
        added,
        value: observed(ip, 42),
    }
}

#[test]
fn full_one_shot_budget_does_not_block_snapshots_or_expiration() -> Result<(), Error> {
    let mut core = Core::new(Limits {
        events: 1,
        advertised_per_source: 1,
        ..Limits::default()
    })?;
    let slow = register(&mut core, true)?;
    let fast = register(&mut core, false)?;
    let provider = core.provider_started(ProviderKind::Interface)?;
    core.global_hint(REMOTE)?;
    core.publish_snapshot(provider, &[observed(LOCAL, 0)], Some(2), 1)?;
    assert_eq!(
        core.reversal_observed(provider, LOCAL, REMOTE, 42),
        Err(Error::WouldBlock)
    );
    assert_eq!(core.pending_events(), 3);
    assert_eq!(core.take_event_for(fast), Some(change(true, LOCAL)));
    core.expire(2)?;
    assert_eq!(core.pending_events(), 2);
    let foreign = Core::new(Limits::default())?.source_attached()?;
    assert_eq!(core.take_event_for(foreign), None);
    assert_eq!(
        core.take_event(),
        Some(Event {
            source: slow,
            kind: EventKind::GlobalHint { ip: REMOTE }
        })
    );
    core.source_stopped(slow)?;
    assert_eq!(core.take_event_for(slow), None);
    assert_eq!(
        core.take_event(),
        Some(Event {
            source: fast,
            kind: change(false, LOCAL)
        })
    );
    assert_eq!(core.take_event(), None);
    Ok(())
}

#[test]
fn removal_survives_readmission_and_rejected_replacement() -> Result<(), Error> {
    let mut core = Core::new(Limits {
        events: 1,
        advertised_per_source: 1,
        ..Limits::default()
    })?;
    let provider = core.provider_started(ProviderKind::Interface)?;
    let first = observed(LOCAL, 0);
    let second = observed([10, 0, 0, 2], 0);
    core.publish_snapshot(provider, &[first], None, 0)?;
    let source = register(&mut core, false)?;
    assert_eq!(core.take_event_for(source), Some(change(true, LOCAL)));
    core.publish_snapshot(provider, &[second], None, 1)?;
    core.publish_snapshot(provider, &[first], Some(3), 1)?;
    assert_eq!(
        core.publish_snapshot(provider, &[first, second], Some(4), 1),
        Err(Error::Capacity)
    );
    assert_eq!(core.next_deadline(), Some(3));
    assert!(core.test_address(source, observed(LOCAL, 42).address)?);
    assert_eq!(core.take_event_for(source), Some(change(false, LOCAL)));
    assert_eq!(core.take_event_for(source), Some(change(true, LOCAL)));
    core.provider_stopped(provider, 2)?;
    assert_eq!(core.take_event_for(source), Some(change(false, LOCAL)));
    assert_eq!(core.take_event(), None);
    Ok(())
}

#[test]
fn one_shot_capacity_is_global_and_slots_return_after_disconnect() -> Result<(), Error> {
    let mut core = Core::new(Limits {
        events: 1,
        ..Limits::default()
    })?;
    let first = register(&mut core, true)?;
    core.global_hint(REMOTE)?;
    let second = register(&mut core, true)?;
    assert_eq!(core.global_hint(LOCAL), Err(Error::Capacity));
    assert_eq!(core.pending_events(), 1);
    assert_eq!(core.take_event_for(second), None);
    core.source_stopped(first)?;
    assert_eq!(core.pending_events(), 0);
    assert_eq!(core.take_event_for(first), None);
    core.global_hint(LOCAL)?;
    assert_eq!(core.global_hint(REMOTE), Err(Error::WouldBlock));
    assert_eq!(
        core.take_event(),
        Some(Event {
            source: second,
            kind: EventKind::GlobalHint { ip: LOCAL },
        })
    );
    assert_eq!(core.take_event(), None);
    Ok(())
}

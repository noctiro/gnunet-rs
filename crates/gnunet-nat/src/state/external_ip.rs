use super::*;

const PUBLIC: [u8; 4] = [203, 0, 113, 7];
const CGNAT: [u8; 4] = [100, 64, 1, 2];

fn v4(ip: [u8; 4], port: u16) -> SocketAddress {
    SocketAddress::V4 { ip, port }
}

fn value(ip: [u8; 4], port: u16, class: AddressClass) -> Advertised {
    Advertised {
        address: v4(ip, port),
        class,
    }
}

fn register(
    core: &mut Core,
    bindings: &[SocketAddress],
    auto: Option<u16>,
) -> Result<Source, Error> {
    let source = core.source_attached()?;
    core.register(
        source,
        RegistrationInput {
            flags: nat::ADDRESSES,
            protocol: 6,
            section: b"transport",
            bindings,
            options: Options {
                auto_external_port: auto,
                ..Options::default()
            },
        },
        1,
    )?;
    Ok(source)
}

fn change(source: Source, added: bool, value: Advertised) -> Option<Event> {
    Some(Event {
        source,
        kind: EventKind::AddressChange { added, value },
    })
}

#[test]
fn global_hints_are_atomic_observations_for_current_subscribers() -> Result<(), Error> {
    fn subscribe(
        core: &mut Core,
        flags: u8,
        protocol: u8,
        enable_upnp: bool,
        ip: [u8; 4],
    ) -> Result<Source, Error> {
        let source = core.source_attached()?;
        core.register(
            source,
            RegistrationInput {
                flags,
                protocol,
                section: b"transport",
                bindings: &[v4(ip, 42)],
                options: Options {
                    enable_upnp,
                    ..Options::default()
                },
            },
            0,
        )?;
        Ok(source)
    }
    let mut core = Core::new(Limits {
        events: 3,
        ..Limits::default()
    })?;
    core.global_hint(PUBLIC)?;
    let first = subscribe(&mut core, nat::ADDRESSES, 6, true, CGNAT)?;
    subscribe(&mut core, nat::REVERSAL, 6, true, CGNAT)?;
    subscribe(&mut core, nat::ADDRESSES, 6, false, CGNAT)?;
    subscribe(&mut core, nat::ADDRESSES, 1, true, CGNAT)?;
    subscribe(&mut core, nat::ADDRESSES, 6, true, PUBLIC)?;
    assert_eq!(core.take_event(), None);
    core.global_hint(PUBLIC)?;
    let second = subscribe(&mut core, nat::ADDRESSES, 17, true, CGNAT)?;
    core.global_hint(PUBLIC)?;
    assert_eq!(core.global_hint(CGNAT), Err(Error::WouldBlock));
    assert_eq!(core.next_deadline(), None);
    core.expire(u64::MAX)?;
    for source in [first, first, second] {
        assert_eq!(
            core.take_event(),
            Some(Event {
                source,
                kind: EventKind::GlobalHint { ip: PUBLIC }
            })
        );
        assert!(!core.test_address(source, v4(PUBLIC, 0))?);
    }
    assert_eq!(core.take_event(), None);
    core.global_hint(CGNAT)?;
    core.source_stopped(first)?;
    assert_eq!(
        core.take_event(),
        Some(Event {
            source: second,
            kind: EventKind::GlobalHint { ip: CGNAT }
        })
    );
    assert_eq!(core.take_event(), None);
    Ok(())
}

#[test]
fn rejected_first_stun_snapshot_releases_provider_slot() -> Result<(), Error> {
    let mut core = Core::new(Limits {
        providers: 1,
        ..Limits::default()
    })?;
    let empty = value([0; 4], 0, AddressClass::EXTERN);
    assert_eq!(
        core.provider_started_with_snapshot(ProviderKind::Stun, &[empty], Some(5), 1),
        Err(Error::InvalidInput)
    );
    assert_eq!(core.next_deadline(), None);
    let live = value(PUBLIC, 0, AddressClass::EXTERN);
    core.provider_started_with_snapshot(ProviderKind::Stun, &[live], Some(5), 1)?;
    assert_eq!(core.next_deadline(), Some(5));
    Ok(())
}

#[test]
fn monitor_and_passive_stun_own_their_hints_independently() -> Result<(), Error> {
    let mut core = Core::new(Limits::default())?;
    let active = core.provider_started(ProviderKind::ExternalIp)?;
    let passive = core.provider_started(ProviderKind::Stun)?;
    let observed = value(PUBLIC, 5555, AddressClass::EXTERN);
    core.publish_snapshot(active, &[observed], Some(3), 1)?;
    let source = register(&mut core, &[v4([10, 0, 0, 1], 2086)], None)?;
    let global = AddressClass(AddressClass::EXTERN.0 | AddressClass::GLOBAL.0);
    let lan = AddressClass(AddressClass::EXTERN.0 | AddressClass::LAN.0);
    assert_eq!(
        core.take_event(),
        change(source, true, value(PUBLIC, 0, global))
    );

    core.publish_snapshot(passive, &[observed], None, 2)?;
    core.expire(3)?;
    assert_eq!(core.take_event(), None);
    let private = value(CGNAT, 5555, AddressClass::EXTERN);
    core.publish_snapshot(active, &[private], None, 3)?;
    assert_eq!(
        core.take_event(),
        change(source, true, value(CGNAT, 0, lan))
    );
    core.publish_snapshot(passive, &[private], None, 3)?;
    assert_eq!(
        core.take_event(),
        change(source, false, value(PUBLIC, 0, global))
    );
    assert_eq!(
        core.take_event(),
        change(source, true, value(CGNAT, 0, global))
    );
    core.provider_stopped(active, 3)?;
    assert_eq!(
        core.take_event(),
        change(source, false, value(CGNAT, 0, lan))
    );
    assert_eq!(core.take_event(), None);
    Ok(())
}

#[test]
fn auto_adds_manual_bindings_without_replacing_the_portless_hint() -> Result<(), Error> {
    let mut core = Core::new(Limits::default())?;
    let wildcard = register(&mut core, &[v4([0; 4], 2086), v4([0; 4], 2087)], Some(0))?;
    let exact = register(&mut core, &[v4(PUBLIC, 2086)], Some(9000))?;
    let _other = register(&mut core, &[v4([203, 0, 113, 8], 2086)], Some(9000))?;
    let provider = core.provider_started(ProviderKind::ExternalIp)?;
    core.publish_snapshot(
        provider,
        &[value(PUBLIC, 5555, AddressClass::EXTERN)],
        None,
        2,
    )?;
    let manual = AddressClass(AddressClass::GLOBAL.0 | AddressClass::MANUAL.0);
    let global = AddressClass(AddressClass::GLOBAL.0 | AddressClass::EXTERN.0);
    for (source, port, class) in [
        (wildcard, 2086, manual),
        (wildcard, 2087, manual),
        (wildcard, 0, global),
        (exact, 9000, manual),
    ] {
        assert_eq!(
            core.take_event(),
            change(source, true, value(PUBLIC, port, class))
        );
    }
    assert_eq!(core.take_event(), None);
    Ok(())
}

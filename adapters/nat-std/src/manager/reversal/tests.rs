use super::*;
use gnunet_nat::state::{Advertised, EventKind, Limits, ProviderKind, RegistrationInput};
use gnunet_wire::official::nat::{AddressClass, REVERSAL};
use std::{future::poll_fn, path::Path};

const LOCAL: [u8; 4] = [10, 0, 0, 1];
const REMOTE: [u8; 4] = [192, 0, 2, 7];

fn register(core: &mut Core) -> Result<Source, Fault> {
    let source = core.source_attached()?;
    core.register(
        source,
        RegistrationInput {
            flags: REVERSAL,
            protocol: 0,
            section: b"transport",
            bindings: &[],
            options: Default::default(),
        },
        0,
    )?;
    Ok(source)
}

async fn observation(workers: &mut ReversalWorkers, core: &mut Core, provider: Provider) -> Event {
    loop {
        let event = poll_fn(|cx| workers.supervisor.poll(cx, Some(0))).await;
        let event = workers.handle_event(event, core, provider, false);
        if !matches!(event, Event::Helper(helpers::Event::Activity)) {
            return event;
        }
    }
}

fn reverse(port: u16) -> EventKind {
    EventKind::Reverse {
        remote: SocketAddress::V4 { ip: REMOTE, port },
    }
}

#[test]
fn full_fanout_drops_only_the_consumed_helper_line() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), check_fanout()).await? })
}

async fn check_fanout() -> Result<(), Failure> {
    let mut core = Core::new(Limits {
        events: 2,
        ..Default::default()
    })?;
    let provider = core.provider_started_with_snapshot(
        ProviderKind::Interface,
        &[Advertised {
            address: SocketAddress::V4 { ip: LOCAL, port: 0 },
            class: AddressClass::LAN,
        }],
        None,
        0,
    )?;
    let original = register(&mut core)?;
    let observer =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/manager/reversal/tests/observer.sh");
    let mut workers = ReversalWorkers::new(Helpers {
        paths: helpers::Paths {
            server: observer,
            client: Default::default(),
        },
        limits: Default::default(),
    })?;
    workers.replace_interfaces(&[LOCAL])?;
    assert!(workers.try_start_observer(&mut |_| {}));
    let helper = workers.interfaces[0]
        .helper
        .ok_or("observer did not start")?;
    for port in [1, 2] {
        assert!(
            matches!(observation(&mut workers, &mut core, provider).await,
                    Event::Helper(helpers::Event::Observation { port: p, .. }) if p == port)
        );
    }
    assert!(
        matches!(observation(&mut workers, &mut core, provider).await,
                Event::ReversalDropped { helper: h, local, remote, error: Fault::WouldBlock }
                    if h == helper && local.octets() == LOCAL && remote.ip().octets() == REMOTE && remote.port() == 3)
    );
    assert_eq!(core.take_event_for(original), Some(reverse(1)));
    assert_eq!(core.take_event_for(original), Some(reverse(2)));
    let late = register(&mut core)?;
    assert!(
        matches!(observation(&mut workers, &mut core, provider).await,
                Event::Helper(helpers::Event::Observation { helper: h, port: 4, .. }) if h == helper)
    );
    for source in [original, late] {
        assert_eq!(core.take_event_for(source), Some(reverse(4)));
        assert_eq!(core.take_event_for(source), None);
    }
    assert!(
        matches!(observation(&mut workers, &mut core, provider).await,
                Event::Helper(helpers::Event::Exited { helper: h, .. }) if h == helper)
    );
    assert_eq!(workers.pending(), 0);
    Ok(())
}

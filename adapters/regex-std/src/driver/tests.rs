use super::{Driver, Failure, Limits, Progress};
use crate::{
    Limits as ServerLimits, Ports, Server,
    dht::{Native, NativeLimits, Provider},
    pils::Signer,
};
use gnunet_dht_client_host::EndpointSource;
use gnunet_pils::{HelloLimits, Profile};
use gnunet_regex_service::{Core, Limits as CoreLimits, Times};
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::regex::{Request, StringBytes};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

#[test]
fn full_tracking_tables_can_retire_and_readmit() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            check_refusal(1, 2)?;
            check_refusal(2, 1)
        })
}

#[expect(
    clippy::panic_in_result_fn,
    reason = "Check exact provider and Core lifecycle at both limits"
)]
fn check_refusal(driver_limit: usize, provider_limit: usize) -> Result<(), Failure> {
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = |name: &str| EndpointSource::unix_with_clock(name.into(), clock.clone());
    let server = Server::new(
        Core::new(CoreLimits::default())?,
        ServerLimits::default(),
        Ports {
            clock: clock.clone(),
            options: Default::default(),
            unix: Default::default(),
        },
    )?;
    let mut signer_instance = gnunet_pils::client::Instance::new();
    let signer = Signer::new(
        &mut signer_instance,
        source("pils-unused"),
        Profile::Reference029,
        HelloLimits {
            maximum_input_bytes: 65535,
            maximum_address_bytes: 65535,
            maximum_addresses: 4096,
        },
    )?;
    let mut dht_instance = gnunet_dht_client_host::Instance::new();
    let provider = Native::new(
        &mut dht_instance,
        source("dht-unused"),
        NativeLimits {
            operations: provider_limit,
            ..NativeLimits::default()
        },
        Instant::now() + Duration::from_secs(30),
    )?;
    let mut driver = Driver::try_new(
        server,
        signer,
        provider,
        Limits {
            operations: driver_limit,
            ..Limits::default()
        },
    )
    .map_err(|failure| failure.error)?;
    let now = Times {
        monotonic: 1,
        absolute: 2,
    };
    let request = Request::Search {
        string: StringBytes::new(b"search")?,
    };
    let core = driver.server.core_mut();
    let first = core.attach()?;
    let refused = core.attach()?;
    core.handle(&first, request, now)?;
    core.handle(&refused, request, now)?;

    assert!(matches!(driver.dispatch()?, Some(Progress::Submitted)));
    let [operation] = driver.operations.as_slice() else {
        return Err(Fault::Conflict.into());
    };
    let original = operation.job.clone();
    let Some(Progress::BackendFailure { job, error }) = driver.dispatch()? else {
        return Err(Fault::Conflict.into());
    };
    assert_ne!(job, original);
    assert_eq!(error.downcast_ref::<Fault>(), Some(&Fault::Capacity));
    assert!(driver.server.core().needs_close(&refused)?);
    assert_eq!(
        driver
            .provider()
            .quiescent(&job)
            .err()
            .as_deref()
            .and_then(|error| error.downcast_ref::<Fault>()),
        Some(&Fault::Stale)
    );
    assert!(!driver.provider().quiescent(&original)?);

    driver.server.core_mut().disconnect(&first)?;
    assert!(matches!(driver.dispatch()?, Some(Progress::Activity)));
    assert!(driver.server.core_mut().release(&first)?);
    driver.server.core_mut().disconnect(&refused)?;
    assert!(driver.server.core_mut().release(&refused)?);

    let retry = driver.server.core_mut().attach()?;
    driver.server.core_mut().handle(&retry, request, now)?;
    assert!(matches!(driver.dispatch()?, Some(Progress::Submitted)));
    driver.server.core_mut().disconnect(&retry)?;
    assert!(matches!(driver.dispatch()?, Some(Progress::Activity)));
    assert!(driver.server.core_mut().release(&retry)?);
    let stopped = driver.stop(|_| {});
    assert!(stopped.drained && stopped.failures.iter().all(Option::is_none));
    Ok(())
}

//! Public PILS observation over TCP with a deliberately delayed announcement.
use super::{Cleanup, Failure, Reporter, Resolver, Signals, hello_limits, run};
use crate::program::{Action, PilsAction, Settings, operation_duration};
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_pils::{MasterKey, Profile, Service};
use gnunet_program_host::{logging::Logger, shared_clock::SharedClock};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time,
};

#[tokio::test]
async fn delayed_identity_obeys_only_the_requested_duration() -> Result<(), Failure> {
    for limit in [None, Some(b"60000".as_slice())] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut config = gnunet_config::Configuration::default();
        config.set_value(b"pils", b"HOSTNAME", Some(b"127.0.0.1"))?;
        config.set_number(b"pils", b"PORT", u64::from(listener.local_addr()?.port()))?;
        let live = LiveConfiguration::new(config);
        let clock = SharedClock::native(16)?;
        let announcement = Service::<512>::new(
            MasterKey::from_seed([9; 32]),
            Profile::Reference029,
            clock.sample()?.now.as_micros(),
            hello_limits(),
        )?;
        let reports = Reporter::new(
            Logger::new(b"gnunet-pils", std::process::id(), false)?,
            clock.clone(),
        );
        let clock = Arc::new(clock);
        let (context, driver) = gnunet_resolver_broker::broker::<8, 256>(
            live.clone(),
            Default::default(),
            gnunet_resolver_broker::native_profile()?,
            clock.clone(),
        )?;
        let source = EndpointSource::live(live, b"pils", context.resolution_context());
        let cleanup = Cleanup::default();
        let mut command = std::pin::pin!(run(
            source,
            Resolver::new(driver, reports, cleanup.clone()),
            clock,
            Settings {
                action: Action::Pils(PilsAction::Identity { once: true }),
                duration: operation_duration(limit)?,
                profile: Profile::Reference029,
                socket: None,
                slice: 65535,
            },
            Signals::new(None)?,
            cleanup,
        ));
        let (mut peer, _) = tokio::select! {
            result = &mut command => return Err(format!("PILS finished before connecting: {result:?}").into()),
            connection = time::timeout(Duration::from_secs(5), listener.accept()) => connection??,
        };
        // Advance only after the real connection exists. Do not let paused time
        // auto-advance while waiting for the kernel to deliver bytes or EOF.
        time::pause();
        time::advance(Duration::from_secs(301)).await;
        time::resume();
        if limit.is_none() {
            peer.write_all(announcement.announcement()).await?;
        }
        let result = time::timeout(Duration::from_secs(5), &mut command).await?;
        match (limit, result) {
            (None, Ok(())) => {}
            (Some(_), Err(error)) if error.to_string().contains("before original deadline") => {}
            (_, other) => {
                return Err(
                    format!("unexpected delayed PILS result for {limit:?}: {other:?}").into(),
                );
            }
        }
        let mut byte = [0];
        if time::timeout(Duration::from_secs(5), peer.read(&mut byte)).await?? != 0 {
            return Err("finished PILS command did not close its observation channel".into());
        }
    }
    Ok(())
}

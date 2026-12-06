//! Same-MQ authority changes while DV retains the original native server.

use super::{
    Authority, Instances, Limits, OriginalOutput, Policies, Progress, Runtime, ServicePorts,
};
use gnunet_client_host::EndpointSource;
use gnunet_pils::{HelloLimits, MasterKey, Profile, Service};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    local::Listener,
};
use gnunet_transport::PeerId;
use gnunet_types::Error as Fault;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, time::Instant};

type Failure = Box<dyn std::error::Error>;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn original_peer_return_cannot_skip_withdrawal_while_dv_retires() -> Result<(), Failure> {
    let mut nonce = [0; 8];
    getrandom::fill(&mut nonce).map_err(|_| Fault::Entropy)?;
    let base = std::env::temp_dir();
    #[cfg(unix)]
    let base = base.canonicalize()?;
    let path = base.join(format!("gn-tr-id-{:016x}", u64::from_be_bytes(nonce)));
    std::fs::create_dir(&path)?;
    let scratch = Scratch(path);
    let path = scratch.0.join("pils");
    let listener = Listener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let now = clock.sample()?.now.as_micros();
    let profile = Profile::Reference029;
    let limits = HelloLimits {
        maximum_input_bytes: 4096,
        maximum_address_bytes: 1024,
        maximum_addresses: 16,
    };
    let original = Service::<4096>::new(MasterKey::from_seed([17; 32]), profile, now, limits)?;
    let replacement = Service::<4096>::new(MasterKey::from_seed([18; 32]), profile, now, limits)?;
    let mut instances = Instances::new();
    let mut runtime = Runtime::new_service(
        &mut instances,
        ServicePorts {
            pils: EndpointSource::unix_with_clock(path, clock.clone()),
            clock,
            journal: super::Journal::open(scratch.0.join("journal"))?,
        },
        Limits::default(),
        Policies::default(),
    )?;
    tokio::time::timeout(Duration::from_secs(3), async {
        let (mut stream, original_peer) = tokio::try_join!(
            async {
                let (mut stream, _) = listener.accept().await?;
                stream.write_all(original.announcement()).await?;
                Ok::<_, Failure>(stream)
            },
            async {
                loop {
                    if let Progress::Activated(peer) = runtime.drive(&[], &[], &mut |_| {}).await? {
                        break Ok::<_, Failure>(peer);
                    }
                }
            },
        )?;
        let before = runtime.pils.identity().ok_or(Fault::Stale)?;
        let actor = runtime.actor.as_mut().ok_or(Fault::Stale)?;
        let epoch = actor.epoch;
        // Keep retirement outstanding at the native gate while exercising
        // the original PILS stream. No DV task or worker is needed here.
        let source = actor
            .server
            .dv_attach_source(PeerId(original_peer), Instant::now())?;

        stream.write_all(replacement.announcement()).await?;
        while runtime.pils.identity() == Some(before) {
            let _event = runtime.drive(&[], &[], &mut |_| {}).await?;
        }
        let changed = runtime.pils.identity().ok_or(Fault::Stale)?;
        assert_ne!(*changed.peer().as_bytes(), original_peer);
        assert_eq!(changed.epoch(), epoch);

        stream.write_all(original.announcement()).await?;
        while runtime.pils.identity() == Some(changed) {
            let _event = runtime.drive(&[], &[], &mut |_| {}).await?;
        }
        let returned = runtime.pils.identity().ok_or(Fault::Stale)?;
        assert_eq!(returned.epoch(), epoch);
        assert_eq!(*returned.peer().as_bytes(), original_peer);
        assert_eq!(runtime.identity(), None);
        assert!(runtime.dv_rotation_pending());
        assert_eq!(runtime.report().retirements, 1);

        let actor = runtime.actor.as_mut().ok_or(Fault::Stale)?;
        assert!(matches!(
            actor.authority,
            Authority::Withdrawing(OriginalOutput::Pending)
        ));
        actor.server.dv_begin_retire_source(&source)?;
        actor.server.dv_retire_source(&source)?;
        loop {
            if let Progress::Activated(peer) = runtime.drive(&[], &[], &mut |_| {}).await? {
                assert_eq!(peer, original_peer);
                break;
            }
        }
        assert_eq!(runtime.report().activations, 2);
        assert_eq!(runtime.report().pils_losses, 0);
        runtime.close()?;
        Ok::<_, Failure>(())
    })
    .await?
}

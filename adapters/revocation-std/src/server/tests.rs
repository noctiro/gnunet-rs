#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert original slot and I/O outcomes"
)]

use super::{
    Client, CloseCause, Domain, Error, Event, Fault, InputSource, Instances, Limits, Ports,
    Progress, Server, Sources,
};
use crate::test_support::{TestDir, TestResult};
use gnunet_client_host::EndpointSource;
use gnunet_gnsrecord::{ZoneKey, ZoneKeyType};
use gnunet_revocation::{Certificate, RevocationConfig, ipc};
use gnunet_service_runtime::{
    clock::{ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    local::{Listener as LocalListener, Stream},
    service::Listener,
};
use gnunet_snapshot_host::{Namespace, backend::Store};
use gnunet_types::AbsoluteTime;
use std::{
    future::{Future, poll_fn},
    path::Path,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use tokio::io::AsyncWriteExt;

struct TestClock(AtomicU64);

impl RuntimeClock for TestClock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        SystemClock.subscribe()
    }
}

fn recover<'id>(
    root: &Path,
    instances: Instances<'id>,
    clock: Arc<dyn RuntimeClock>,
) -> TestResult<Server<'id>> {
    let (store, loaded) = Store::open(Namespace::Revocation, root.join("db"), Default::default())?;
    Ok(Server::recover(
        store,
        loaded,
        instances,
        Sources {
            core: EndpointSource::unix_with_clock(root.join("core"), clock.clone()),
            setu: EndpointSource::unix_with_clock(root.join("setu"), clock.clone()),
            core_order: gnunet_core_client_host::ClassOrder::Little,
        },
        RevocationConfig {
            matching_bits: 0,
            epoch_duration: 60_000_000,
        },
        Limits {
            clients: 3,
            ..Limits::default()
        },
        Ports {
            options: Default::default(),
            unix: Default::default(),
            clock,
        },
    )?)
}

fn run(test: impl Future<Output = TestResult>) -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), test).await? })
}

async fn attach(
    service: &mut Server<'_>,
    listener: &Listener<'_>,
    path: &Path,
) -> TestResult<(Stream, Client)> {
    let socket = Stream::connect(path).await?;
    let accepted = poll_fn(|cx| listener.poll_canonical_connection(cx)).await?;
    let client = service
        .admit(accepted, &mut |_| {})?
        .ok_or(Fault::Capacity)?;
    Ok((socket, client))
}

#[test]
fn retired_client_cannot_reply_to_reused_slot_and_expiry_closes_every_original() -> TestResult {
    run(async {
        let root = TestDir::new()?;
        let path = root.0.join("ipc");
        let local = LocalListener::bind(&path)?;
        let listener = Listener::Unix(&local);
        let mut core = gnunet_core_client_host::Instance::new();
        let setu = gnunet_setu_client_host::Instance::new();
        let clock = Arc::new(TestClock(AtomicU64::new(200)));
        let mut service = recover(
            &root.0,
            Instances {
                core: &mut core,
                setu: &setu,
            },
            clock.clone(),
        )?;

        let (_old_socket, old) = attach(&mut service, &listener, &path).await?;
        let (_next_socket, next) = attach(&mut service, &listener, &path).await?;
        service.close_client(&old, &mut |_| {})?;
        // New logical admissions after rollback must not reorder the hard clock.
        clock.0.store(100, Relaxed);
        let (_fresh_socket, fresh) = attach(&mut service, &listener, &path).await?;
        clock.0.store(300, Relaxed);
        let (_last_socket, last) = attach(&mut service, &listener, &path).await?;
        assert_eq!(old.slot, fresh.slot);
        assert_ne!(old, fresh);
        assert_eq!(
            service.peers.native_due().map(|(_, slot)| slot),
            Some(next.slot)
        );
        assert_eq!(
            service.peers.logical_due().map(|(_, slot)| slot),
            Some(fresh.slot)
        );

        let foreign = Client {
            domain: Rc::new(Domain),
            ..fresh.clone()
        };
        for stale in [&old, &foreign] {
            assert!(matches!(
                service.close_client(stale, &mut |_| {}),
                Err(Error::Fault(Fault::Stale))
            ));
            // A late result has nowhere to write, even if its slot is occupied.
            service.queue_response(stale, 1, ipc::Response::Revoke(0), None)?;
        }

        let first = service.peers.logical_due().ok_or(Fault::Stale)?.0;
        let all = super::bound(clock.0.load(Relaxed), service.limits.first_input)?.until;
        let mut closed = Vec::new();
        let mut record = |event| {
            if let Event::Closed(client, CloseCause::Deadline) = event {
                closed.push(client.value());
            }
        };
        service.native_expiry(Some(first), &mut record)?;
        assert!(service.client_slot(&fresh).is_none());
        assert!(service.client_slot(&next).is_some());
        service.native_expiry(Some(all), &mut record)?;
        assert_eq!(closed, [fresh.value(), next.value(), last.value()]);
        let stopped = service.shutdown(|_| {}).await;
        assert!(stopped.failure.is_none() && stopped.network.is_ok());
        assert!(stopped.storage.is_ok() && stopped.verification.is_ok());
        Ok::<_, Box<dyn std::error::Error>>(())
    })
}

#[test]
fn waiting_certificate_resumes_when_the_other_verification_finishes() -> TestResult {
    run(async {
        let root = TestDir::new()?;
        let path = root.0.join("ipc");
        let local = LocalListener::bind(&path)?;
        let listener = Listener::Unix(&local);
        let mut core = gnunet_core_client_host::Instance::new();
        let setu = gnunet_setu_client_host::Instance::new();
        let now = SystemClock.sample()?.now.as_micros();
        let mut service = recover(
            &root.0,
            Instances {
                core: &mut core,
                setu: &setu,
            },
            Arc::new(SystemClock),
        )?;
        let (mut first, first_id) = attach(&mut service, &listener, &path).await?;
        let (mut second, second_id) = attach(&mut service, &listener, &path).await?;
        for (socket, identity) in [(&mut first, 1), (&mut second, 2)] {
            // A structural certificate with an invalid signature needs no work hashes.
            let public = ZoneKey::new(ZoneKeyType::Edkey, [identity; 32]);
            let certificate = Certificate::from_parts(
                public,
                now,
                0,
                &std::array::from_fn(|i| i as u64),
                &[0; 64],
            );
            let mut bytes = [0; ipc::REVOKE_BYTES];
            ipc::Request::Revoke(certificate.proof()?).encode(&mut bytes)?;
            socket.write_all(&bytes).await?;
        }

        let mut inputs = Vec::new();
        let mut record = |event| {
            if let Event::Input(InputSource::Application(client, 1)) = event {
                inputs.push(client.value());
            }
        };
        // Leave the worker's original receipt untouched while the second source
        // reads a complete frame and runs out of native I/O to wait on.
        poll_fn(|cx| match service.poll_peers(cx, now, &mut record) {
            Err(error) => Poll::Ready(Err(error)),
            Ok(true) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Ok(false)
                if [&first_id, &second_id].iter().any(|id| {
                    service
                        .peers
                        .get(id.slot)
                        .is_some_and(|p| p.io.frame().is_some())
                }) =>
            {
                Poll::Ready(Ok(()))
            }
            Ok(false) => Poll::Pending,
        })
        .await?;
        assert_eq!(service.report().verification_jobs, 1);
        while service.report().closed != 2 {
            assert_eq!(
                service.drive(&[], None, &mut record).await?,
                Progress::Activity
            );
        }
        inputs.sort_unstable();
        assert_eq!(inputs, [first_id.value(), second_id.value()]);
        assert_eq!(service.report().verification_jobs, 2);
        let stopped = service.shutdown(|_| {}).await;
        assert!(stopped.failure.is_none() && stopped.network.is_ok());
        Ok(())
    })
}

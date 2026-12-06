//! Foreground lifecycle with a real independent DV PILS client and store.

use super::{Directory, Failure, pils};
use gnunet_config::Configuration;
use gnunet_service_runtime::Activation;
use gnunet_transport_dv_store_host as store;
use gnunet_transport_peerstore_runtime::{Limits, startup};
use std::{future::poll_fn, task::Poll, time::Duration};
use tokio::sync::Notify;

#[tokio::test(flavor = "current_thread")]
async fn foreground_joins_distance_vector_store_before_returning() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let pils_path = directory.0.join("pils");
    let mut pils = pils(&pils_path, 17).await?;
    let mut config = Configuration::default();
    for (section, path) in [
        (b"pils".as_slice(), pils_path),
        (b"transport", directory.0.join("tr")),
        (b"peerstore", directory.0.join("ps")),
    ] {
        config.set_value(
            section,
            b"UNIXPATH",
            Some(&gnunet_native::os_bytes::encode(path.as_os_str())),
        )?;
    }
    let ledger = directory.0.join("dv");
    config.set_value(
        b"transport-rust",
        b"DV_STORE",
        Some(&gnunet_native::os_bytes::encode(ledger.as_os_str())),
    )?;
    config.set_value(b"transport-rust", b"DV_STORE_RECORDS", Some(b"64"))?;
    let stop = Notify::new();
    let expected = pils.identity()?;
    let foreground = startup::foreground_service(
        startup::ServiceStartup {
            config: &config,
            activation: Activation::default(),
            state_directory: directory.0.join("state"),
            included_hellos: None,
            limits: startup::ConfiguredLimits::read(&config, Limits::default())?,
        },
        async |_, _, peer| {
            assert_eq!(peer, expected);
            Ok(())
        },
        async {
            stop.notified().await;
            Ok(())
        },
        |_| {},
        |_| {},
    );

    let mut attached = false;
    let report = tokio::time::timeout(Duration::from_secs(10), async {
        let mut inspect = tokio::time::interval(Duration::from_millis(10));
        let drive = poll_fn(|cx| {
            pils.poll(cx)?;
            if inspect.poll_tick(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
            // The fixture observer, the outer owner and the independent DV
            // source each hold one real PILS MQ. Only the DV path owns `ledger`.
            if !attached && pils.host.clients() == 3 && ledger.is_dir() {
                attached = true;
                stop.notify_one();
            }
            Poll::<Result<(), Failure>>::Pending
        });
        tokio::select! {
            result = foreground => result,
            result = drive => result.and_then(|()| Err("PILS driver stopped".into())),
        }
    })
    .await??;
    assert!(attached);
    assert_eq!(report.activations, 1);
    assert_eq!(report.graceful_drains, 1);
    tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| {
            pils.poll(cx)?;
            if pils.host.clients() == 1 {
                Poll::Ready(Ok::<(), Failure>(()))
            } else {
                Poll::Pending
            }
        }),
    )
    .await??;

    // Opening again recovers the original canonical image under the same
    // writer fence. A retained foreground worker would still own that fence.
    let mut reopened = store::Provider::open(&ledger, store::Limits { records: 64 })?;
    let recovered = reopened.shutdown(|_| {}).await;
    assert!(recovered.original.is_none());
    assert!(recovered.validation.is_none());
    let worker = recovered.worker?;
    assert!(worker.failure.is_none());
    assert_eq!(worker.generation, 1);
    Ok(())
}

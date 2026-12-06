use super::{EmbeddedSettings, LocalEndpoints, serve_embedded};
use crate::test_support::{TestResult, private_directory};
use gnunet_config::Configuration;
use gnunet_service_runtime::clock::SystemClock;
use gnunet_snapshot_host::{
    Namespace,
    backend::{Limits, Store},
};
use std::{
    future::{Future, poll_fn},
    io,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::sync::oneshot;

#[test]
fn stop_waits_for_admitted_recovery_without_publishing_readiness() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), exercise_stop_during_recovery()).await?
        })
}

async fn exercise_stop_during_recovery() -> TestResult {
    let directory = private_directory()?;
    let endpoint = directory.path().join("revocation");
    let store = directory.path().join("db");
    let config = Configuration::default();
    let (release, held) = oneshot::channel();
    let (reached, ready) = oneshot::channel();
    let worker = tokio::task::spawn_blocking(move || {
        reached
            .send(())
            .map_err(|()| io::Error::from(io::ErrorKind::BrokenPipe))?;
        held.blocking_recv().map_err(io::Error::other)
    });
    ready.await?;

    let (signal, stop) = oneshot::channel();
    let mut service = pin!(serve_embedded(
        EmbeddedSettings {
            config: &config,
            endpoints: LocalEndpoints {
                revocation: endpoint.clone(),
                core: directory.path().join("core"),
                setu: directory.path().join("setu"),
            },
            store: store.clone(),
            clock: Arc::new(SystemClock),
        },
        async { stop.await.map_err(io::Error::other) },
        |_| Err(io::Error::other("stopped recovery announced readiness")),
    ));
    let first = poll_fn(|cx| Poll::Ready(service.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "{first:?}");
    assert!(endpoint.try_exists()?);
    assert!(!store.try_exists()?);
    signal
        .send(())
        .map_err(|()| io::Error::from(io::ErrorKind::BrokenPipe))?;
    let stopping = poll_fn(|cx| Poll::Ready(service.as_mut().poll(cx))).await;
    assert!(stopping.is_pending(), "{stopping:?}");

    release
        .send(())
        .map_err(|()| io::Error::from(io::ErrorKind::BrokenPipe))?;
    worker.await??;
    service.await?;
    assert!(!endpoint.try_exists()?);
    let (_owner, recovered) = Store::open(Namespace::Revocation, &store, Limits::default())?;
    assert_eq!(recovered.generation(), 1);
    Ok(())
}

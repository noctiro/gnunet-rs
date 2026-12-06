use super::{Cause, EmbeddedSettings, Shutdown, serve_embedded};
use crate::{
    server::{Backend, LocalStorage},
    test_support::{PKEY, PrivateDirectory},
};
use gnunet_service_runtime::{clock::SystemClock, local::Stream};
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{OK, RESULT_LEN, Request, Response},
};
use std::{
    future::{pending, ready},
    io,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
    task::{LocalSet, spawn_local},
};

fn settings(endpoint: &Path, store: &Path) -> EmbeddedSettings {
    EmbeddedSettings {
        endpoint: endpoint.to_owned(),
        backend: Backend::Local(LocalStorage::Flat(store.to_owned())),
        cache_limits: Default::default(),
        limits: Default::default(),
        unix: Default::default(),
        tolerant: false,
        clock: Arc::new(SystemClock),
        shutdown: Shutdown::IMMEDIATE,
    }
}

#[test]
fn embedded_recovers_before_readiness_and_retires_listener_and_storage() -> Result<(), Cause> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(LocalSet::new().run_until(async {
            tokio::time::timeout(Duration::from_secs(5), persist_and_recover()).await?
        }))
}

async fn persist_and_recover() -> Result<(), Cause> {
    let directory = PrivateDirectory::new()?;
    let endpoint = directory.path().join("nc");
    let store = directory.path().join("cache");
    let (publish, announced) = oneshot::channel();
    let (stop, draining) = oneshot::channel();
    let service = spawn_local(serve_embedded(
        settings(&endpoint, &store),
        async { draining.await.map_err(io::Error::other) },
        |ready| {
            publish
                .send(ready)
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
        },
    ));
    assert_eq!(announced.await?.cache.entries, 0);

    let mut stream = Stream::connect(&endpoint).await?;
    let cache = Request::Cache {
        rid: 3,
        expiration: AbsoluteTime::UNIX_EPOCH,
        block: PKEY,
    };
    let mut request = vec![0; cache.encoded_len()?];
    cache.encode(&mut request)?;
    stream.write_all(&request).await?;
    let mut reply = [0; RESULT_LEN];
    stream.read_exact(&mut reply).await?;
    assert!(matches!(
        Response::decode(&reply)?,
        Response::Cache { rid: 3, result: OK }
    ));

    stop.send(())
        .map_err(|()| io::Error::from(io::ErrorKind::BrokenPipe))?;
    let report = service.await??;
    assert_eq!(
        (
            report.accepted,
            report.closed,
            report.handled,
            report.written
        ),
        (1, 1, 1, 1)
    );
    assert!(!endpoint.try_exists()?);
    assert!(store.is_file());

    let recovered = serve_embedded(settings(&endpoint, &store), pending(), |ready| {
        assert_eq!(ready.cache.entries, 1);
        Err(io::ErrorKind::Interrupted.into())
    })
    .await;
    let cause = recovered
        .err()
        .ok_or_else(|| io::Error::other("readiness refusal was lost"))?;
    assert_eq!(
        cause
            .source()
            .and_then(|error| error.downcast_ref::<io::Error>())
            .map(io::Error::kind),
        Some(io::ErrorKind::Interrupted)
    );
    assert!(!endpoint.try_exists()?);
    Ok(())
}

#[test]
fn ready_stop_does_not_create_listener_or_storage() -> Result<(), Cause> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let endpoint = directory.path().join("nc");
            let store = directory.path().join("cache");
            let report = serve_embedded(settings(&endpoint, &store), ready(Ok(())), |_| {
                Err(io::Error::other("stopped service announced readiness"))
            })
            .await?;
            assert_eq!(report.accepted, 0);
            assert!(directory.path().read_dir()?.next().is_none());
            Ok(())
        })
}

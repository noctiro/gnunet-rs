use super::{Config, Error, Limits, ProtocolError, Server, ServiceOptions, UnixAccess};
use crate::backend::{self, Heap, RowLimits};
use gnunet_datastore::backend::Failure;
use gnunet_service_runtime::clock::SystemClock;
use gnunet_wire::official::datastore::MAX_VALUE_BYTES;
use std::{io, sync::Arc, thread};
use tokio::sync::oneshot;

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

#[test]
fn backend_startup_failure_preserves_the_worker_error() -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let caller = thread::current().id();
        let (opened, opening_thread) = oneshot::channel();
        let Err(error) = Server::new_with(
            Config::default(),
            Limits::default(),
            ServiceOptions::default(),
            UnixAccess::default(),
            Arc::new(SystemClock),
            move || {
                let _sent = opened.send(thread::current().id());
                Heap::new(RowLimits {
                    max_records: 0,
                    ..RowLimits::default()
                })
            },
        )
        .await
        else {
            return Err("an invalid backend opened".into());
        };
        assert_ne!(caller, opening_thread.await?);
        let Error::Backend { certainty, source } = error.as_ref() else {
            return Err(error.into());
        };
        assert_eq!(*certainty, Failure::BeforeCommit);
        assert_eq!(
            source
                .downcast_ref::<backend::Error>()
                .map(|error| error.stage),
            Some("heap-limits")
        );
        Ok(())
    })
}

#[test]
fn invalid_service_does_not_open_storage() -> Result<(), Box<dyn std::error::Error>> {
    runtime()?.block_on(async {
        let (opened, opening) = oneshot::channel();
        let Err(error) = Server::new_with(
            Config {
                max_value_bytes: MAX_VALUE_BYTES + 1,
                ..Config::default()
            },
            Limits::default(),
            ServiceOptions::default(),
            UnixAccess::default(),
            Arc::new(SystemClock),
            move || {
                let _sent = opened.send(());
                Heap::new(RowLimits::default())
            },
        )
        .await
        else {
            return Err("an invalid service started".into());
        };
        assert!(matches!(
            error.as_ref(),
            Error::Protocol(ProtocolError::InvalidInput)
        ));
        assert!(opening.await.is_err());
        Ok(())
    })
}

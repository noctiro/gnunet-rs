use super::{Driver, Error, Fault, Limits, Port};
use crate::{
    ConsumeProfile,
    test_support::{Failure, Setup, request},
};
use gnunet_client_host::LiveConfiguration;
use gnunet_config::Configuration;
use std::{
    fs,
    future::{Future, poll_fn},
    sync::atomic::Ordering,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::sync::Semaphore;

fn start(setup: &Setup, limits: Limits) -> Result<(Port, Driver), Error> {
    Driver::start(
        LiveConfiguration::new(Configuration::default()),
        setup.directory().join("config"),
        setup.clock.clone(),
        limits,
    )
}

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), test).await? })
}

#[test]
fn invalid_capacity_never_claims_the_target() -> Result<(), Failure> {
    run(async {
        let setup = Setup::new()?;
        for requests in [0, Semaphore::MAX_PERMITS + 1, usize::MAX] {
            let limits = Limits {
                requests,
                ..Limits::default()
            };
            assert!(matches!(
                start(&setup, limits),
                Err(Error::Core(Fault::InvalidInput))
            ));
            assert!(fs::read_dir(setup.directory())?.next().is_none());
        }
        for requests in [1, 16, Semaphore::MAX_PERMITS] {
            let limits = Limits {
                requests,
                ..Limits::default()
            };
            let (_port, mut driver) = start(&setup, limits)?;
            driver.shutdown().await?;
        }
        Ok(())
    })
}

#[test]
fn independent_contexts_and_port_enforce_the_smaller_output_limit() -> Result<(), Failure> {
    run(async {
        let setup = Setup::new()?;
        for port_limit in [1, 2, 3] {
            let (port, mut driver) = start(
                &setup,
                Limits {
                    output_bytes: port_limit,
                    ..Limits::default()
                },
            )?;
            for output_bytes in [1, 2, 3] {
                let mut context =
                    setup.context(ConsumeProfile::Canonical, Duration::from_secs(2))?;
                context.limits.output_bytes = output_bytes;
                let context = context.with_configuration(&port)?;
                let result = context.execute(request("GET", "/config", b"", None)?).await;
                if output_bytes.min(port_limit) < 2 {
                    assert!(matches!(result, Err(Error::Core(Fault::Capacity))));
                } else {
                    assert_eq!(result?.body.as_slice(), b"{}");
                }
            }
            assert_eq!(port.get(b"").is_ok(), port_limit >= 2);
            driver.shutdown().await?;
        }
        Ok(())
    })
}

#[test]
fn embedded_requests_cannot_expand_handler_storage() -> Result<(), Failure> {
    run(async {
        let setup = Setup::new()?;
        let (port, mut driver) = start(&setup, Limits::default())?;
        let mut context = setup.context(ConsumeProfile::Canonical, Duration::from_secs(2))?;
        context.limits.bytes = 6;
        context.limits.output_bytes = 16;
        let context = context.with_configuration(&port)?;
        let post = request("POST", "/config/audit", br#"{"a":1}"#, None)?;
        assert!(matches!(
            context.execute(post).await,
            Err(Error::Core(Fault::TooLarge))
        ));
        let copying = request("GET", "/copying", b"", None)?;
        let Err(error @ Error::Core(Fault::Capacity)) = context.execute(copying).await else {
            return Err("static body exceeded its handler limit".into());
        };
        assert!(matches!(
            crate::http::error_response(&error, None, context.limits.output_bytes),
            Err(Error::Core(Fault::Capacity))
        ));
        assert_eq!(driver.shutdown().await?.completed, 0);
        Ok(())
    })
}

#[test]
fn refused_post_never_reaches_the_worker() -> Result<(), Failure> {
    run(async {
        let setup = Setup::new()?;
        let body = br#"{"audit":{"key":1}}"#;
        let defaults = gnunet_json::Limits::default();
        for json in [
            gnunet_json::Limits {
                bytes: body.len() - 1,
                ..defaults
            },
            gnunet_json::Limits {
                nodes: 1,
                ..defaults
            },
            gnunet_json::Limits {
                depth: 1,
                ..defaults
            },
            gnunet_json::Limits {
                work: 1,
                ..defaults
            },
        ] {
            for (handler, backend) in [(json, defaults), (defaults, json)] {
                let (port, mut driver) = start(
                    &setup,
                    Limits {
                        json: backend,
                        ..Limits::default()
                    },
                )?;
                let mut context =
                    setup.context(ConsumeProfile::Canonical, Duration::from_secs(2))?;
                context.limits.json = handler;
                let context = context.with_configuration(&port)?;
                let result = context
                    .execute(request("POST", "/config", body, None)?)
                    .await;
                assert!(matches!(result, Err(Error::Core(Fault::Capacity))));
                assert!(driver.receiver.is_empty());
                assert_eq!(port.state.generation.load(Ordering::Acquire), 0);
                assert!(port.snapshot()?.get(b"audit", b"key").is_none());
                assert!(!setup.directory().join("config").try_exists()?);
                driver.shutdown().await?;
            }
        }
        Ok(())
    })
}

#[test]
fn image_budget_and_cancellation_preserve_the_original_commit() -> Result<(), Failure> {
    run(async {
        let setup = Setup::new()?;
        let path = setup.directory().join("config");
        let image = b"[audit]\nkey = x\n\n";
        let (port, mut driver) = start(
            &setup,
            Limits {
                image_bytes: image.len(),
                ..Limits::default()
            },
        )?;
        let context = setup
            .context(ConsumeProfile::Canonical, Duration::from_secs(2))?
            .with_configuration(&port)?;
        let post = |body: &[u8]| request("POST", "/config/audit", body, None);
        let mut first = Box::pin(context.execute(post(br#"{"key":"x"}"#)?));
        let response = poll_fn(|cx| {
            if let Poll::Ready(response) = first.as_mut().poll(cx) {
                return Poll::Ready(response);
            }
            if let Poll::Ready(result) = driver.poll(cx) {
                result?;
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await?;
        assert_eq!(response.status, 200);
        let refused = context.execute(post(br#"{"key":"xx"}"#)?).await;
        assert!(matches!(refused, Err(Error::Core(Fault::Capacity))));
        assert!(driver.receiver.is_empty());
        assert_eq!(fs::read(&path)?, image);
        assert_eq!(port.state.generation.load(Ordering::Acquire), 1);
        assert_eq!(
            port.snapshot()?.get(b"audit", b"key"),
            Some(b"x".as_slice())
        );

        let mut pending = Box::pin(context.execute(post(br#"{"key":"y"}"#)?));
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(driver.receiver.len(), 1);
        drop(pending);
        poll_fn(|cx| driver.poll(cx)).await?;
        assert_eq!(port.state.generation.load(Ordering::Acquire), 2);
        assert_eq!(fs::read(path)?, b"[audit]\nkey = y\n\n");
        assert_eq!(
            port.snapshot()?.get(b"audit", b"key"),
            Some(b"y".as_slice())
        );
        let stopped = driver.shutdown().await?;
        assert_eq!(stopped.completed, 2);
        assert_eq!(stopped.generation, 2);
        Ok(())
    })
}

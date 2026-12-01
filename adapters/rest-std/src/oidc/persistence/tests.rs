//! Private-store recovery and the boundary between queued and admitted changes.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert transaction and recovery behavior while propagating fixture errors"
)]

use super::{Change, KeySource, Options, Progress, backend, wall_now};
use crate::{
    Error,
    oidc::{Access, Grant, Limits, Provider},
    output::{bytes, copy},
    test_support::{Failure, Setup},
};
use gnunet_gnsrecord::{ZoneKey, ZoneKeyType};
use gnunet_types::Error as Fault;
use std::{
    future::{Future, poll_fn},
    path::Path,
    sync::Arc,
    task::{Context, Waker},
    time::Duration,
};
use tokio::time::Instant;
use zeroize::Zeroizing;

const ISSUER: &[u8] = b"https://issuer.test";
const LOGIN: &[u8] = b"https://login.test/ui";
const SECRET: &[u8] = b"explicit nonsecret fixture signing key";
const SUBJECT: ZoneKey = ZoneKey::new(ZoneKeyType::Edkey, [23; 32]);
const STORE_BYTES: usize = 96 * 1024;

fn options(directory: &Path) -> Result<Options<'static>, Error> {
    Ok(Options {
        directory: directory.to_path_buf(),
        signer: KeySource::Hs512 {
            secret: copy(SECRET)?,
            limits: Default::default(),
        },
        origin: ISSUER,
        login_ui: LOGIN,
        client_secret: None,
        limits: Limits::default(),
        snapshot_bytes: STORE_BYTES,
    })
}

#[test]
fn queued_exchange_can_cancel_but_an_admitted_exchange_commits_after_request_drop()
-> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let setup = Setup::new()?;
            let directory = setup.directory().join("oidc");
            let (provider, mut driver) =
                Provider::persistent(setup.clock.clone(), options(&directory)?).await?;
            let mut cx = Context::from_waker(Waker::noop());
            let now = provider.now()?;
            let reservation = provider.reserve()?;
            let row = reservation.row;
            let serial = reservation.serial;
            let until = now.checked_add(60_000_000).ok_or(Fault::Overflow)?;
            let hard = Instant::now() + Duration::from_secs(60);
            let mut issue = Box::pin(reservation.publish(
                copy(b"storage fixture authorization code")?,
                copy(b"https://client.test")?,
                copy(b"https://client.test/return")?,
                SUBJECT,
                until,
                hard,
            ));
            assert!(issue.as_mut().poll(&mut cx).is_pending());
            assert!(
                provider.state.borrow().grants[row]
                    .as_ref()
                    .and_then(Grant::issued)
                    .is_none()
            );
            assert!(matches!(
                poll_fn(|cx| driver.poll(cx)).await?,
                Progress::Committed { generation: 2, .. }
            ));
            issue.await?;
            drop(reservation);

            let bound = provider.bound(now, Duration::from_secs(60))?;
            let mut token = bytes(23_000)?;
            token.fill(b'x');
            let access = Arc::new(Access {
                bound,
                subject: SUBJECT,
                token,
            });
            let change = || Change::Exchange {
                row,
                serial,
                access_row: 0,
                access: access.clone(),
            };
            let port = provider
                .persistent
                .as_ref()
                .ok_or("missing persistence port")?;
            let mut abandoned = Box::pin(port.submit(&provider, change(), until, hard));
            assert!(abandoned.as_mut().poll(&mut cx).is_pending());
            drop(abandoned);
            assert!(matches!(
                poll_fn(|cx| driver.poll(cx)).await?,
                Progress::NotAdmitted { serial: 2 }
            ));
            assert!(
                provider.state.borrow().grants[row]
                    .as_ref()
                    .and_then(Grant::issued)
                    .is_some()
            );
            assert!(provider.state.borrow().accesses[0].is_none());

            let mut admitted = Box::pin(port.submit(&provider, change(), until, hard));
            assert!(admitted.as_mut().poll(&mut cx).is_pending());
            assert!(driver.poll(&mut cx).is_pending());
            assert!(driver.active.is_some());
            drop(admitted);
            assert!(matches!(
                poll_fn(|cx| driver.poll(cx)).await?,
                Progress::Committed {
                    serial: 3,
                    generation: 3
                }
            ));
            {
                let state = provider.state.borrow();
                assert!(state.grants[row].is_none());
                assert!(Arc::ptr_eq(
                    state.accesses[0].as_ref().ok_or("missing access")?,
                    &access
                ));
            }
            assert!(!driver.shutdown().await.failed());
            drop(provider);

            let (recovered, driver) =
                Provider::persistent(setup.clock.clone(), options(&directory)?).await?;
            {
                let state = recovered.state.borrow();
                assert!(state.grants.iter().all(Option::is_none));
                let actual = state
                    .accesses
                    .iter()
                    .flatten()
                    .next()
                    .ok_or("missing recovered access")?;
                assert_eq!(actual.subject, SUBJECT);
                assert_eq!(actual.bound.until, bound.until);
                assert_eq!(actual.bound.wall_until, bound.wall_until);
                assert!(actual.token.as_slice() == access.token.as_slice());
            }
            assert!(!driver.shutdown().await.failed());
            Ok(())
        })
}

fn append_blob(body: &mut Vec<u8>, value: &[u8]) -> Result<(), Failure> {
    body.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
    body.extend_from_slice(value);
    Ok(())
}

#[test]
fn recovers_existing_format_without_reviving_an_expired_grant() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let setup = Setup::new()?;
            let directory = setup.directory().join("existing");
            let now = setup.clock.sample()?.now.as_micros();
            let wall = wall_now()?;
            let future = now.checked_add(60_000_000).ok_or(Fault::Overflow)?;
            let wall_future = wall.checked_add(60_000_000).ok_or(Fault::Overflow)?;
            let mut body = Zeroizing::new(b"RSTOID02".to_vec());
            body.extend_from_slice(&2u32.to_be_bytes());
            for number in [2u64, now, wall] {
                body.extend_from_slice(&number.to_be_bytes());
            }
            for value in [ISSUER, LOGIN, b"", SECRET] {
                append_blob(&mut body, value)?;
            }
            body.extend_from_slice(&1u32.to_be_bytes()); // grant count
            body.extend_from_slice(&1u32.to_be_bytes()); // access count
            for number in [1u64, future, wall] {
                body.extend_from_slice(&number.to_be_bytes());
            }
            body.extend_from_slice(&SUBJECT.to_wire());
            for value in [
                b"expired-code".as_slice(),
                b"https://client.test",
                b"https://client.test/return",
            ] {
                append_blob(&mut body, value)?;
            }
            for number in [future, wall_future] {
                body.extend_from_slice(&number.to_be_bytes());
            }
            body.extend_from_slice(&SUBJECT.to_wire());
            append_blob(&mut body, b"live access fixture")?;
            let (mut store, _) = backend::Store::open(
                backend::Namespace::Oidc,
                &directory,
                backend::Limits {
                    body_bytes: STORE_BYTES,
                },
            )?;
            store.commit(0, body)?;
            drop(store);

            let mut wrong_issuer = options(&directory)?;
            wrong_issuer.origin = b"https://different.test";
            assert!(matches!(
                Provider::persistent(setup.clock.clone(), wrong_issuer).await,
                Err(Error::Core(Fault::Conflict))
            ));
            let (recovered, driver) =
                Provider::persistent(setup.clock.clone(), options(&directory)?).await?;
            {
                let state = recovered.state.borrow();
                assert_eq!(state.next, 2);
                assert!(state.grants.iter().all(Option::is_none));
                let active = state
                    .accesses
                    .iter()
                    .flatten()
                    .next()
                    .ok_or("missing live access")?;
                assert!(active.token.as_slice() == b"live access fixture");
                assert_eq!(active.bound.until, future);
                assert_eq!(active.bound.wall_until, wall_future);
            }
            assert!(!driver.shutdown().await.failed());
            Ok(())
        })
}

//! Original worker receipts, cancellation and reopening the exact DV format.
#![expect(
    clippy::panic_in_result_fn,
    reason = "check durable state and original worker outcomes"
)]

use super::{
    Admission, Cause, Event, Limits, NAMESPACE, PeerId, Protocol, Provider, Request, Shutdown,
};
use gnunet_snapshot_host::backend::{Limits as SnapshotLimits, Store};
use gnunet_transport_dv_crypto::Instance;
use std::{fs, future::poll_fn, path::PathBuf, time::SystemTime};
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> TestResult<Self> {
        let unique = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("gnunet-dv-store-{}-{unique}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

fn on_disk_image(rows: &[(u8, PeerId, u64)]) -> Zeroizing<Vec<u8>> {
    let mut body = b"GNDVM001".to_vec();
    body.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    body.extend_from_slice(&[0; 4]);
    for (kind, peer, stamp) in rows {
        body.push(*kind);
        body.extend_from_slice(&[0; 7]);
        body.extend_from_slice(&peer.0);
        body.extend_from_slice(&stamp.to_be_bytes());
    }
    Zeroizing::new(body)
}

fn stopped(report: Shutdown, generation: u64) -> TestResult {
    assert!(
        report.original.is_none() && report.validation.is_none(),
        "{report:?}"
    );
    assert_eq!(report.worker?.generation, generation);
    Ok(())
}

fn refused<T>(result: Result<T, super::Error>, reason: Protocol) -> TestResult {
    let Err(error) = result else {
        return Err(format!("expected {reason:?}").into());
    };
    assert!(
        matches!(error.cause, Cause::Protocol(actual) if actual == reason),
        "{error:?}"
    );
    Ok(())
}

#[test]
fn inserts_and_canceled_replacements_preserve_the_catalog_on_reopen() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("catalog");
    let limits = Limits { records: 3 };
    let raw_limits = SnapshotLimits {
        body_bytes: 16 + 3 * 48,
    };
    let first = PeerId([1; 32]);
    let second = PeerId([3; 32]);
    let (mut raw, _) = Store::open(NAMESPACE, &path, raw_limits)?;
    raw.commit(0, on_disk_image(&[(1, second, 99), (2, second, 5)]))?;
    drop(raw);

    let crypto = Instance::new();
    let source = crypto.source(PeerId([9; 32]), 1, 100)?;
    let token = source.task(1, 2, 90)?.token();
    let load = |peer| Request::box_load(token, peer);
    let store = |peer, stamp| Request::box_store(token, peer, stamp);
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let mut provider = Provider::open(&path, limits)?;
            assert_eq!(provider.load(load(first))?.value(), None);
            assert_eq!(provider.load(load(second))?.value(), Some(5));

            let Admission::Queued { operation, job } = provider.store(store(first, 0))? else {
                return Err("first insert did not queue".into());
            };
            refused(provider.load(load(first)), Protocol::WouldBlock)?;
            let event = poll_fn(|cx| provider.poll(cx)).await?;
            assert!(
                matches!(event, Some(Event::Committed(done)) if done.operation() == &operation
            && done.job() == Some(&job) && done.stamp() == 0 && !done.canceled())
            );
            refused(
                provider.store(store(PeerId([2; 32]), 6)),
                Protocol::Capacity,
            )?;

            let Admission::Queued { operation, job } = provider.store(store(second, 9))? else {
                return Err("replacement at capacity did not queue".into());
            };
            let canceled = provider.cancel(&operation)?;
            assert_eq!(canceled.job(), &job);
            let event = poll_fn(|cx| provider.poll(cx)).await?;
            assert!(
                matches!(event, Some(Event::Committed(done)) if done.operation() == &operation
            && done.job() == Some(&job) && done.stamp() == 9 && done.canceled())
            );
            refused(provider.store(store(second, 8)), Protocol::StaleGeneration)?;
            let same = provider.store(store(second, 9))?;
            assert!(
                matches!(same, Admission::Known(done) if done.job().is_none()
            && done.evidence().snapshot_job() == Some(&job) && done.evidence().generation() == 3)
            );
            stopped(provider.close(|_| {}).await, 3)?;

            let mut reopened = Provider::open(&path, limits)?;
            let recovered = reopened.load(load(second))?;
            assert_eq!(recovered.value(), Some(9));
            assert!(recovered.evidence().snapshot_job().is_none());
            assert_eq!(reopened.load(load(first))?.value(), Some(0));
            stopped(reopened.close(|_| {}).await, 3)
        })?;
    let (_raw, recovered) = Store::open(NAMESPACE, path, raw_limits)?;
    assert_eq!(
        recovered.into_body().as_slice(),
        on_disk_image(&[(1, second, 99), (2, first, 0), (2, second, 9)]).as_slice()
    );
    Ok(())
}

#[test]
fn install_failure_fences_the_original_canceled_job_after_publication() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("catalog");
    let limits = Limits { records: 1 };
    let crypto = Instance::new();
    let source = crypto.source(PeerId([9; 32]), 1, 100)?;
    let token = source.task(1, 2, 90)?.token();
    let peer = PeerId([1; 32]);
    let load = Request::box_load(token, peer);
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let mut provider = Provider::open(&path, limits)?;
            let Admission::Queued { operation, job } =
                provider.store(Request::box_store(token, peer, 7))?
            else {
                return Err("insert did not queue".into());
            };
            let _canceled = provider.cancel(&operation)?;
            // Simulate a lost in-memory source while its original worker still owns the edit.
            provider.image = super::format::Image::empty(super::format::limit(limits.records)?)?;
            let outcome = poll_fn(|cx| provider.poll(cx)).await?;
            let Some(Event::Failed {
                operation: Some(original),
                job: Some(admitted),
                canceled: true,
                error,
            }) = outcome
            else {
                return Err("lost catalog did not report the original canceled write".into());
            };
            assert_eq!(original, operation);
            assert_eq!(admitted, job);
            assert_eq!(error.stage, "install-catalog");
            assert!(error.uncertain);
            refused(provider.load(load), Protocol::Stale)?;
            let report = provider.close(|_| {}).await;
            assert!(report.validation.is_none() && report.original.is_some());
            assert_eq!(report.worker?.generation, 2);

            let mut reopened = Provider::open(&path, limits)?;
            assert_eq!(reopened.load(load)?.value(), Some(7));
            stopped(reopened.close(|_| {}).await, 2)
        })
}

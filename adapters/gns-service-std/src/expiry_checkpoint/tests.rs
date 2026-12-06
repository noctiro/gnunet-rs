use super::{
    Body, Cause, Checkpoint, Eligibility, ExpiryCheckpointError, Location, NAMESPACE, Phase, Store,
    StoreLimits,
};
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{Error, Failure, Instance, Limits, Lookup, Policy, Record, Resolver, ZoneKey};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordType, serialize};
use std::{future::poll_fn, io, task::Poll, time::Duration};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const LABEL: &str = "example";
const EXPIRY: u64 = 200;
const BEFORE_EXPIRY: u64 = EXPIRY - 1;
const BLOCK_EXPIRY: u64 = EXPIRY + 2;
const PRIMARY: [u8; 4] = [192, 0, 2, 1];
const SHADOW: [u8; 4] = [192, 0, 2, 2];

fn seal(zone: &ZoneSecret, records: &[RecordData<'_>], expiry: u64) -> Result<Vec<u8>, Error> {
    let mut scalars = ['\0'; 16];
    let mut normalized = [0; 16];
    let label = Label::normalize(LABEL, &mut scalars, &mut normalized)?;
    let mut payload = [0; 64];
    let length = serialize(records, &mut payload)?;
    let mut wire = [0; 512];
    Ok(zone
        .seal(label, expiry, &payload[..length], &mut wire)?
        .as_bytes()
        .to_vec())
}

fn primary_and_shadow(zone: &ZoneSecret) -> Result<Vec<u8>, Error> {
    seal(
        zone,
        &[
            RecordData {
                expiration_time: EXPIRY,
                record_type: RecordType::A,
                flags: RecordFlags::NONE,
                data: &PRIMARY,
            },
            RecordData {
                expiration_time: BLOCK_EXPIRY,
                record_type: RecordType::A,
                flags: RecordFlags::SHADOW,
                data: &SHADOW,
            },
        ],
        BLOCK_EXPIRY,
    )
}

fn cached(
    resolver: &mut Resolver<'_>,
    zone: ZoneKey,
    wire: &[u8],
    now: u64,
) -> Result<Result<Vec<Record>, Failure>, Error> {
    let query = resolver.lookup(Lookup {
        zone,
        name: LABEL,
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 1,
    })?;
    let revocation = resolver.effect(query)?.ok_or(Error::NotReady)?.id;
    resolver.revoked(revocation, false)?;
    let cache = resolver.effect(query)?.ok_or(Error::NotReady)?.id;
    resolver.cached(cache, Some(wire), now)?;
    resolver.take_result(query)?.ok_or(Error::NotReady)
}

async fn close(
    checkpoint: &mut Checkpoint,
    resolver: &mut Resolver<'_>,
) -> Result<(), ExpiryCheckpointError> {
    poll_fn(|cx| {
        checkpoint.poll(cx, resolver, true)?;
        if checkpoint.stopped() {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    })
    .await
}

async fn confirm(
    checkpoint: &mut Checkpoint,
    resolver: &mut Resolver<'_>,
    revision: u64,
) -> Result<(), ExpiryCheckpointError> {
    poll_fn(|cx| {
        checkpoint.poll(cx, resolver, false)?;
        match checkpoint.eligibility(revision) {
            Eligibility::Committed => Poll::Ready(Ok(())),
            Eligibility::Pending => Poll::Pending,
            Eligibility::Failed => Poll::Ready(Err(Error::Storage.into())),
        }
    })
    .await
}

#[test]
fn one_receipt_confirms_batched_observations_and_survives_reopen() -> TestResult {
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory.path().join("home");
    let path = root.join("data/gns/expiry");
    let location = || Location::Managed {
        root: &root,
        directory: &path,
    };
    let limits = Limits::default();
    let key = ZoneSecret::Edkey(EdkeySecret::from_seed([17; 32]));
    let zone = key.public_key();
    let expired = primary_and_shadow(&key)?;
    let other = seal(
        &key,
        &[RecordData {
            expiration_time: BLOCK_EXPIRY,
            record_type: RecordType::A,
            flags: RecordFlags::NONE,
            data: &PRIMARY,
        }],
        BLOCK_EXPIRY,
    )?;

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut first = Instance::new();
                let (mut resolver, mut checkpoint) =
                    Checkpoint::open(&mut first, limits, location())?;
                assert!(matches!(
                    cached(&mut resolver, zone, &expired, BEFORE_EXPIRY)?,
                    Ok(records) if records.len() == 1 && records[0].data == PRIMARY
                ));
                assert!(matches!(
                    cached(&mut resolver, zone, &expired, EXPIRY + 1)?,
                    Ok(records) if records.len() == 1 && records[0].data == SHADOW
                ));
                let shadow = resolver.expiry_revision();
                assert!(matches!(
                    checkpoint.eligibility(shadow),
                    Eligibility::Pending
                ));
                assert!(matches!(
                    cached(&mut resolver, zone, &expired, BLOCK_EXPIRY + 1)?,
                    Err(Failure::NotFound)
                ));
                let expired_revision = resolver.expiry_revision();
                assert!(expired_revision > shadow);
                assert!(matches!(
                    checkpoint.eligibility(expired_revision),
                    Eligibility::Pending
                ));
                confirm(&mut checkpoint, &mut resolver, expired_revision).await?;
                assert!(matches!(
                    checkpoint.eligibility(shadow),
                    Eligibility::Committed
                ));
                assert_eq!(checkpoint.generation, 1);
                close(&mut checkpoint, &mut resolver).await?;

                // Keep the first checkpoint alive: completion must already have
                // joined its worker and released the original directory lease.
                let mut restarted = Instance::new();
                let (mut reopened, mut reopened_checkpoint) =
                    Checkpoint::open(&mut restarted, limits, location())?;
                assert!(matches!(
                    cached(&mut reopened, zone, &expired, BEFORE_EXPIRY)?,
                    Err(Failure::NotFound)
                ));
                assert!(matches!(
                    cached(&mut reopened, zone, &other, BEFORE_EXPIRY)?,
                    Ok(records) if records.len() == 1 && records[0].data == PRIMARY
                ));
                close(&mut reopened_checkpoint, &mut reopened).await?;
                Ok(())
            })
            .await?
        })
}

#[test]
fn a_failed_worker_receipt_does_not_confirm_its_cut() -> TestResult {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("expiry");
    let limits = Limits::default();
    let key = ZoneSecret::Edkey(EdkeySecret::from_seed([17; 32]));
    let zone = key.public_key();
    let wire = primary_and_shadow(&key)?;

    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut first = Instance::new();
                let (mut resolver, mut checkpoint) = Checkpoint::open(&mut first, limits, Location::Direct(&path))?;
                assert!(matches!(
                    cached(&mut resolver, zone, &wire, EXPIRY + 1)?,
                    Ok(records) if records.len() == 1 && records[0].data == SHADOW
                ));
                let confirmed = resolver.expiry_revision();
                confirm(&mut checkpoint, &mut resolver, confirmed).await?;

                assert!(matches!(
                    cached(&mut resolver, zone, &wire, BLOCK_EXPIRY + 1)?,
                    Err(Failure::NotFound)
                ));
                let revision = resolver.expiry_revision();
                let bytes = resolver.take_expiry_checkpoint()?.ok_or(Error::NotReady)?;
                let body = Body::encoded(bytes.len(), |_| Err(io::ErrorKind::WriteZero.into()));
                // Use the real worker and snapshot store, with failure confined to the body.
                let job = checkpoint
                    .worker
                    .submit(checkpoint.generation, body)
                    .map_err(|(error, _)| error)?;
                checkpoint.phase = Phase::Writing {
                    job,
                    generation: checkpoint.generation + 1,
                    revision,
                };
                let error = poll_fn(|cx| match checkpoint.poll(cx, &mut resolver, false) {
                    Ok(()) => Poll::Pending,
                    Err(error) => Poll::Ready(error),
                })
                .await;
                assert!(matches!(
                    error,
                    ExpiryCheckpointError(Cause::Store(ref failure))
                        if failure.io.as_ref().is_some_and(|io| io.kind() == io::ErrorKind::WriteZero)
                ));
                assert!(matches!(checkpoint.eligibility(revision), Eligibility::Failed));
                assert!(matches!(checkpoint.eligibility(confirmed), Eligibility::Committed));
                close(&mut checkpoint, &mut resolver).await?;

                let mut restarted = Instance::new();
                let (mut reopened, mut reopened_checkpoint) =
                    Checkpoint::open(&mut restarted, limits, Location::Direct(&path))?;
                assert_eq!(reopened_checkpoint.generation, 1);
                assert!(matches!(
                    cached(&mut reopened, zone, &wire, BEFORE_EXPIRY)?,
                    Ok(records) if records.len() == 1 && records[0].data == SHADOW
                ));
                close(&mut reopened_checkpoint, &mut reopened).await?;
                Ok(())
            })
            .await?
        })
}

#[test]
fn malformed_checkpoint_is_not_reset() -> TestResult {
    const MALFORMED: &[u8] = b"bad expiry state";
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("expiry");
    let limits = Limits::default();
    let store_limits = StoreLimits {
        body_bytes: Resolver::expiry_checkpoint_byte_limit(limits)?,
    };
    let (mut store, _) = Store::open(NAMESPACE, &path, store_limits)?;
    store.commit(
        0,
        Body::encoded(MALFORMED.len(), |out| out.write_all(MALFORMED)),
    )?;
    drop(store);

    let mut instance = Instance::new();
    assert!(matches!(
        Checkpoint::open(&mut instance, limits, Location::Direct(&path)),
        Err(ExpiryCheckpointError(Cause::State(Error::Malformed)))
    ));
    let (_, recovered) = Store::open(NAMESPACE, &path, store_limits)?;
    assert_eq!(recovered.generation(), 1);
    assert_eq!(recovered.into_body().as_slice(), MALFORMED);
    Ok(())
}

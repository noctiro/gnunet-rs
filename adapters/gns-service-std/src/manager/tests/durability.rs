use super::*;
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{EffectKind, OwnedSignedFrame};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, serialize};
use gnunet_wire::official::OwnedFrame;

const EXPIRED: &str = "expired";
const LIVE: &str = "live";
const EXPIRY: u64 = 200;
const BEFORE: AbsoluteTime = AbsoluteTime::from_micros(EXPIRY - 1);
const AFTER: AbsoluteTime = AbsoluteTime::from_micros(EXPIRY + 1);
const ADDRESS: [u8; 4] = [192, 0, 2, 1];
const FALLBACK: [u8; 4] = [192, 0, 2, 2];
const WATCHDOG: Duration = Duration::from_secs(5);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Clone)]
struct CacheEntry {
    key: [u8; 64],
    bytes: Vec<u8>,
}

impl CacheEntry {
    fn seal(
        zone: &ZoneSecret,
        name: &str,
        expiration: u64,
        records: &[RecordData<'_>],
    ) -> Result<Self, Error> {
        let mut scalars = ['\0'; 16];
        let mut normalized = [0; 16];
        let label = Label::normalize(name, &mut scalars, &mut normalized)?;
        let mut payload = [0; 64];
        let length = serialize(records, &mut payload)?;
        let mut wire = [0; 512];
        Ok(Self {
            key: gnunet_gnscrypto::query(zone.public_key(), label)?,
            bytes: zone
                .seal(label, expiration, &payload[..length], &mut wire)?
                .as_bytes()
                .to_vec(),
        })
    }
}

fn address(expiration_time: u64, flags: RecordFlags, data: &[u8; 4]) -> RecordData<'_> {
    RecordData {
        expiration_time,
        record_type: RecordType::A,
        flags,
        data,
    }
}

#[derive(Clone)]
enum Source {
    Cache([CacheEntry; 2]),
    Remote {
        candidate: CacheEntry,
        stores: Vec<Bounds>,
    },
}

impl Source {
    fn cached() -> Result<(ZoneKey, Self), Error> {
        let key = ZoneSecret::Edkey(EdkeySecret::from_seed([17; 32]));
        let live_until = EXPIRY + 100;
        Ok((
            key.public_key(),
            Self::Cache([
                CacheEntry::seal(
                    &key,
                    EXPIRED,
                    EXPIRY,
                    &[address(EXPIRY, RecordFlags::NONE, &ADDRESS)],
                )?,
                CacheEntry::seal(
                    &key,
                    LIVE,
                    live_until,
                    &[address(live_until, RecordFlags::NONE, &ADDRESS)],
                )?,
            ]),
        ))
    }

    fn remote() -> Result<(ZoneKey, Self), Error> {
        let key = ZoneSecret::Edkey(EdkeySecret::from_seed([17; 32]));
        let live_until = EXPIRY + 100;
        let candidate = CacheEntry::seal(
            &key,
            LIVE,
            live_until,
            &[
                address(EXPIRY, RecordFlags::NONE, &ADDRESS),
                address(live_until, RecordFlags::SHADOW, &FALLBACK),
            ],
        )?;
        Ok((
            key.public_key(),
            Self::Remote {
                candidate,
                stores: Vec::new(),
            },
        ))
    }

    fn stores(&self) -> &[Bounds] {
        match self {
            Self::Cache(_) => &[],
            Self::Remote { stores, .. } => stores,
        }
    }
}

struct Reply(Option<Value>);

impl Operation for Reply {
    type Error = Error;
    type Report = ();

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Error> {
        None
    }

    fn poll(&mut self, _: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Error>> {
        self.0
            .take()
            .map_or(Poll::Pending, |value| Poll::Ready(Ok(value)))
    }

    fn begin_close(&mut self) -> Option<Error> {
        None
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Close<(), Error>> {
        Poll::Ready(Close::Closed(()))
    }
}

impl Provider for Source {
    type Operation = Reply;

    fn start(&mut self, effect: &EffectKind, bounds: Bounds) -> Result<Reply, Error> {
        let value = match (self, effect) {
            (source, EffectKind::Remote { key }) => {
                return source.start_refresh(crate::RefreshEffect::Get(key), bounds);
            }
            (source, EffectKind::CachePut { block }) => {
                return source.start_refresh(crate::RefreshEffect::Store(block), bounds);
            }
            (_, EffectKind::Revocation { .. }) => Value::Revocation(false),
            (Self::Cache(entries), EffectKind::Cache { key }) => {
                let entry = entries
                    .iter()
                    .find(|entry| entry.key == *key)
                    .ok_or(Error::NotFound)?;
                Value::Cache(Some(OwnedSignedFrame::verify_owned(OwnedFrame::new(
                    entry.bytes.clone(),
                ))?))
            }
            (Self::Remote { candidate, .. }, EffectKind::Cache { key })
                if *key == candidate.key =>
            {
                Value::Cache(None)
            }
            _ => return Err(Error::InvalidInput),
        };
        Ok(Reply(Some(value)))
    }

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Error> {
        None
    }

    fn poll_shared(&mut self, _: &mut Context<'_>) -> Poll<Shared<Error>> {
        Poll::Pending
    }

    fn begin_close(&mut self) -> Option<Error> {
        None
    }

    fn is_closed(&self) -> bool {
        true
    }
}

impl crate::RefreshProvider for Source {
    type RefreshOperation = Reply;

    fn start_refresh(
        &mut self,
        effect: crate::RefreshEffect<'_>,
        bounds: Bounds,
    ) -> Result<Reply, Error> {
        let value = match (self, effect) {
            (Self::Remote { candidate, .. }, crate::RefreshEffect::Get(key))
                if *key == candidate.key =>
            {
                Value::Block(OwnedFrame::new(candidate.bytes.clone()))
            }
            (Self::Remote { candidate, stores }, crate::RefreshEffect::Store(block))
                if block.bytes() == candidate.bytes.as_slice() =>
            {
                stores.push(bounds);
                Value::Stored(1)
            }
            _ => return Err(Error::InvalidInput),
        };
        Ok(Reply(Some(value)))
    }
}

fn request(zone: ZoneKey, name: &str) -> Lookup<'_> {
    Lookup {
        zone,
        name,
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 8,
    }
}

fn bounds(until: u64) -> Result<Bounds, Error> {
    Bounds::new(
        AbsoluteTime::from_micros(until),
        Instant::now() + Duration::from_secs(60),
    )
}

fn manager<'a>(
    instance: &'a mut Instance,
    source: Source,
    path: &Path,
) -> TestResult<Manager<'a, Source>> {
    Ok(Manager::new_with_expiry_checkpoint(
        instance,
        source,
        Limits::default(),
        refresh::Limits {
            jobs: 0,
            ..refresh::Limits::default()
        },
        path,
    )?)
}

fn ready_now<'a>(
    manager: &mut Manager<'a, Source>,
    now: AbsoluteTime,
) -> TestResult<Vec<QueryId<'a>>> {
    let mut ready = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..32 {
        match manager.poll(&mut cx, now) {
            Poll::Ready(Ok(Event::Ready { query })) => ready.push(query),
            Poll::Ready(Ok(Event::ExpiryCheckpointFailed(error))) => return Err(error.into()),
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Err(error.into()),
            Poll::Pending => return Ok(ready),
        }
    }
    Err(Error::NotReady.into())
}

async fn next_ready<'a>(
    manager: &mut Manager<'a, Source>,
    now: AbsoluteTime,
) -> TestResult<QueryId<'a>> {
    loop {
        match poll_fn(|cx| manager.poll(cx, now)).await? {
            Event::Ready { query } => return Ok(query),
            Event::ExpiryCheckpointFailed(error) => return Err(error.into()),
            _ => {}
        }
    }
}

async fn close(manager: &mut Manager<'_, Source>) -> TestResult {
    manager.begin_close()?;
    loop {
        match poll_fn(|cx| manager.poll_close(cx)).await? {
            Event::Stopped => return Ok(()),
            Event::ExpiryCheckpointFailed(error) => return Err(error.into()),
            _ => {}
        }
    }
}

#[test]
fn shared_expiry_waits_for_commit_without_blocking_unrelated_lookup() -> TestResult {
    let directory = gnunet_test_fixtures::private_directory()?;
    let (zone, cache) = Source::cached()?;
    let mut instance = Instance::new();
    let mut manager = manager(&mut instance, cache, &directory.path().join("expiry"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    // Enter the runtime without driving its timer. The coalescing timer cannot
    // dispatch a write until block_on, even if the machine is descheduled here.
    let (first, replay) = {
        let _scope = runtime.enter();
        let first = manager.lookup(request(zone, EXPIRED), bounds(600)?, AFTER)?;
        assert!(ready_now(&mut manager, AFTER)?.is_empty());
        let replay = manager.lookup(request(zone, EXPIRED), bounds(600)?, BEFORE)?;
        let live = manager.lookup(request(zone, LIVE), bounds(600)?, BEFORE)?;
        assert_eq!(ready_now(&mut manager, BEFORE)?, [live]);
        assert_eq!(manager.operations(), 0);
        assert_eq!(manager.take_result(first)?, None);
        assert_eq!(manager.take_result(replay)?, None);
        assert!(matches!(
            manager.take_result(live)?,
            Some(Ok(records)) if records.len() == 1 && records[0].data == ADDRESS
        ));
        (first, replay)
    };

    runtime.block_on(async {
        tokio::time::timeout(WATCHDOG, async {
            let released = [
                next_ready(&mut manager, BEFORE).await?,
                next_ready(&mut manager, BEFORE).await?,
            ];
            assert!(released.contains(&first) && released.contains(&replay));
            for query in [first, replay] {
                assert_eq!(manager.take_result(query)?, Some(Err(Failure::NotFound)));
            }
            close(&mut manager).await
        })
        .await?
    })
}

#[test]
fn cancelling_and_expiring_waiters_preserves_pending_evidence() -> TestResult {
    let directory = gnunet_test_fixtures::private_directory()?;
    let path = directory.path().join("expiry");
    let (zone, cache) = Source::cached()?;
    let mut instance = Instance::new();
    let mut original = manager(&mut instance, cache.clone(), &path)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let request = request(zone, EXPIRED);
    {
        let _scope = runtime.enter();
        let cancel = original.lookup(request, bounds(600)?, AFTER)?;
        let deadline = AbsoluteTime::from_micros(300);
        let timeout = original.lookup(request, bounds(deadline.as_micros())?, AFTER)?;
        assert!(ready_now(&mut original, AFTER)?.is_empty());
        assert_eq!(original.operations(), 0);
        assert_eq!(original.take_result(cancel)?, None);
        assert_eq!(original.take_result(timeout)?, None);

        original.cancel(cancel)?;
        let released = ready_now(&mut original, deadline)?;
        assert_eq!(released.len(), 2);
        assert!(released.contains(&cancel) && released.contains(&timeout));
        assert_eq!(original.take_result(cancel)?, Some(Err(Failure::Cancelled)));
        assert_eq!(
            original.take_result(timeout)?,
            Some(Err(Failure::Fault(Error::Timeout)))
        );
    }

    runtime.block_on(async {
        tokio::time::timeout(WATCHDOG, async {
            close(&mut original).await?;
            let mut restarted = Instance::new();
            let mut reopened = manager(&mut restarted, cache, &path)?;
            let query = reopened.lookup(request, bounds(600)?, BEFORE)?;
            assert_eq!(next_ready(&mut reopened, BEFORE).await?, query);
            assert_eq!(reopened.take_result(query)?, Some(Err(Failure::NotFound)));
            close(&mut reopened).await
        })
        .await?
    })
}

#[test]
fn foreground_cache_put_waits_for_expiry_checkpoint_under_original_bounds() -> TestResult {
    let directory = gnunet_test_fixtures::private_directory()?;
    let (zone, source) = Source::remote()?;
    let mut instance = Instance::new();
    let mut manager = manager(&mut instance, source, &directory.path().join("expiry"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let request = Lookup {
        policy: Policy::CacheThenRemote,
        ..request(zone, LIVE)
    };
    let original_bounds = bounds(600)?;
    let active = {
        let _scope = runtime.enter();
        let active = manager.lookup(request, original_bounds, AFTER)?;
        let deadline = AbsoluteTime::from_micros(EXPIRY + 25);
        let timed_out = manager.lookup(request, bounds(deadline.as_micros())?, AFTER)?;
        assert!(ready_now(&mut manager, AFTER)?.is_empty());
        assert_eq!(manager.operations(), 0);
        assert!(manager.provider().stores().is_empty());
        assert_eq!(manager.take_result(active)?, None);
        assert_eq!(ready_now(&mut manager, deadline)?, [timed_out]);
        assert_eq!(
            manager.take_result(timed_out)?,
            Some(Err(Failure::Fault(Error::Timeout)))
        );
        assert!(manager.provider().stores().is_empty());
        active
    };

    runtime.block_on(async {
        tokio::time::timeout(WATCHDOG, async {
            assert_eq!(next_ready(&mut manager, BEFORE).await?, active);
            assert_eq!(manager.provider().stores(), [original_bounds]);
            assert!(matches!(
                manager.take_result(active)?,
                Some(Ok(records)) if records.len() == 1 && records[0].data == FALLBACK
            ));
            close(&mut manager).await
        })
        .await?
    })
}

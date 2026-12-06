use super::*;
use crate::Close;
use crate::test_support::NoOperation;
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{Lookup, Policy, RecordType, Resolver};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, serialize};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    future::poll_fn,
    rc::Rc,
    task::Waker,
};

const RECEIVED_AT: u64 = 100;

fn seal(zone: &ZoneSecret, name: &str, expiration: u64, wire: &mut [u8]) -> Result<usize, Error> {
    seal_records(
        zone,
        name,
        expiration,
        &[RecordData {
            expiration_time: expiration,
            record_type: RecordType::A,
            flags: RecordFlags::NONE,
            data: &[192, 0, 2, 1],
        }],
        wire,
    )
}

fn seal_records(
    zone: &ZoneSecret,
    name: &str,
    expiration: u64,
    records: &[RecordData<'_>],
    wire: &mut [u8],
) -> Result<usize, Error> {
    let mut scalars = ['\0'; 32];
    let mut normalized = [0; 32];
    let label = Label::normalize(name, &mut scalars, &mut normalized)?;
    let mut payload = [0; 64];
    let size = serialize(records, &mut payload)?;
    Ok(zone
        .seal(label, expiration, &payload[..size], wire)?
        .as_bytes()
        .len())
}

fn intent(
    resolver: &mut Resolver<'_>,
    zone: &ZoneSecret,
    name: &str,
) -> Result<CacheRefresh, Error> {
    let query = resolver.lookup(Lookup {
        zone: zone.public_key(),
        name,
        record_type: RecordType::A,
        policy: Policy::CacheThenRemote,
        recursion_limit: 16,
    })?;
    let revocation = resolver.effect(query)?.ok_or(Error::NotReady)?.id;
    resolver.revoked(revocation, false)?;

    let mut wire = [0; 512];
    let size = seal(zone, name, 1000, &mut wire)?;
    let cache = resolver.effect(query)?.ok_or(Error::NotReady)?.id;
    resolver.cached(cache, Some(&wire[..size]), RECEIVED_AT)?;
    resolver
        .take_result(query)?
        .ok_or(Error::NotReady)?
        .map_err(|_| Error::NotReady)?;
    resolver.take_cache_refresh().ok_or(Error::NotReady)
}

#[test]
fn expiry_during_get_retirement_releases_the_candidate_but_keeps_the_operation()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _runtime = runtime.enter();
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([26; 32]));
    let mut instance = gnunet_gns::Instance::new();
    let mut resolver = Resolver::new(&mut instance, gnunet_gns::Limits::default())?;
    resolver.enable_cache_refresh(true);
    let limits = Limits::default();
    let mut pool = Pool::new(limits)?;
    let Some(Event::Queued { id }) = pool.admit(intent(&mut resolver, &zone, "alpha")?) else {
        return Err(Error::NotReady.into());
    };
    let remote = Rc::new(Gate::default());
    let mut wire = [0; 512];
    let len = seal(
        &zone,
        "alpha",
        RECEIVED_AT + 2 * limits.timeout.0,
        &mut wire,
    )?;
    remote
        .values
        .borrow_mut()
        .push_back(Value::Block(OwnedFrame::copy_from(&wire[..len])?));
    let mut provider = Stages {
        pending: [(Stage::Remote, remote.clone())].into(),
        admitted: Vec::new(),
    };
    let mut cx = Context::from_waker(Waker::noop());
    let now = AbsoluteTime::from_micros(RECEIVED_AT);
    assert!(matches!(
        provider.poll(&mut pool, now, &mut resolver, None),
        Some(Event::Started {
            stage: Stage::Remote,
            expired: false,
            ..
        })
    ));
    let (_, original) = provider.admitted[0];
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(
        provider.poll(&mut pool, now, &mut resolver, None),
        Some(Event::Selected { id: selected, .. }) if selected == id
    ));
    assert!(pool.jobs.bytes() > 0);
    assert_eq!(pool.next_until(), Some(original.until()));
    assert!(pool.guard(&mut cx).is_none());
    assert!(pool.poll_close().is_none());

    let at = original.until();
    assert!(matches!(
        provider.poll(&mut pool, at, &mut resolver, None),
        Some(Event::Expired { id: expired }) if expired == id
    ));
    assert_eq!(pool.jobs.bytes(), 0);
    assert_eq!(pool.operations(), 1);
    assert_eq!(pool.next_until(), None);
    assert_eq!(pool.next_hard(), None);
    assert!(pool.guard(&mut cx).is_none());
    assert!(provider.poll(&mut pool, at, &mut resolver, None).is_none());

    remote.can_close.set(true);
    remote.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(
        pool.poll_close(),
        Some(Event::Retired { id: retired, stage: Stage::Remote, .. }) if retired == id
    ));
    assert!(matches!(pool.poll_close(), Some(Event::Finished { id: finished }) if finished == id));
    assert!(pool.is_empty());
    assert_eq!(provider.admitted.len(), 1);
    Ok(())
}

#[test]
fn optional_refresh_admission_recovers_after_the_burst_drains()
-> Result<(), Box<dyn std::error::Error>> {
    let mut instance = gnunet_gns::Instance::new();
    let core = gnunet_gns::Limits::default();
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([23; 32]));
    let mut resolver = Resolver::new(&mut instance, core)?;
    resolver.enable_cache_refresh(true);
    let [first, second, overflow, later] =
        ["alpha", "beta", "gamma", "delta"].map(|name| intent(&mut resolver, &zone, name));
    let limits = Limits {
        jobs: 2,
        ..Limits::default()
    };
    let mut pool = Pool::<NoOperation>::new(limits)?;
    let mut cx = Context::from_waker(Waker::noop());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _runtime = runtime.enter();

    for hint in [first?, second?] {
        assert!(matches!(pool.admit(hint), Some(Event::Queued { .. })));
        assert!(pool.guard(&mut cx).is_none());
    }
    assert!(matches!(
        pool.admit(overflow?),
        Some(Event::Refused {
            id: None,
            reason: Error::Capacity
        })
    ));
    let now = AbsoluteTime::from_micros(RECEIVED_AT + limits.timeout.0);
    for _ in 0..limits.jobs {
        let Some(Event::Expired { id }) =
            pool.poll(now, |_, _| Err(Error::Unavailable), &mut resolver, None)
        else {
            return Err(Error::NotReady.into());
        };
        assert!(matches!(pool.poll_close(), Some(Event::Finished { id: closed }) if closed == id));
    }
    assert!(pool.is_empty());
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(pool.admit(later?), Some(Event::Queued { .. })));
    Ok(())
}

#[test]
fn expiring_a_queued_refresh_preserves_the_other_starts() -> Result<(), Box<dyn std::error::Error>>
{
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([23; 32]));
    let mut instance = gnunet_gns::Instance::new();
    let mut resolver = Resolver::new(&mut instance, gnunet_gns::Limits::default())?;
    resolver.enable_cache_refresh(true);
    let mut pool = Pool::new(Limits::default())?;
    let expired = Instant::now();
    let live = expired + std::time::Duration::from_secs(60);
    for (id, label, hard) in [
        (Id(1), "alpha", live),
        (Id(2), "beta", expired),
        (Id(3), "gamma", live),
    ] {
        pool.jobs
            .admit(id, intent(&mut resolver, &zone, label)?, hard)?;
    }

    let now = AbsoluteTime::from_micros(RECEIVED_AT);
    let mut provider = Stages {
        pending: [Stage::Remote; 2]
            .map(|stage| (stage, Rc::default()))
            .into(),
        admitted: Vec::new(),
    };
    assert!(matches!(
        pool.guard(&mut Context::from_waker(Waker::noop())),
        Some(Event::Expired { id: Id(2) })
    ));
    assert!(matches!(
        pool.poll_close(),
        Some(Event::Finished { id: Id(2) })
    ));
    assert!(pool.poll_close().is_none());
    for expected in [Id(1), Id(3)] {
        assert!(matches!(
            provider.poll(&mut pool, now, &mut resolver, None),
            Some(Event::Started { id, stage: Stage::Remote, expired: false }) if id == expected
        ));
    }
    Ok(())
}

#[derive(Default)]
struct Gate {
    wake: RefCell<Option<Waker>>,
    values: RefCell<VecDeque<Value>>,
    guard_polls: Cell<usize>,
    value_polls: Cell<usize>,
    closing: Cell<bool>,
    can_close: Cell<bool>,
}

impl Gate {
    fn watch(&self, cx: &Context<'_>) {
        *self.wake.borrow_mut() = Some(cx.waker().clone());
    }

    fn waker(&self) -> Result<Waker, Error> {
        self.wake.borrow().clone().ok_or(Error::NotReady)
    }

    fn counts(&self) -> (usize, usize) {
        (self.guard_polls.get(), self.value_polls.get())
    }
}

struct Gated(Rc<Gate>);

impl Operation for Gated {
    type Error = Error;
    type Report = ();

    fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Error> {
        self.0.guard_polls.set(self.0.guard_polls.get() + 1);
        self.0.watch(cx);
        None
    }

    fn poll(&mut self, cx: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Error>> {
        self.0.value_polls.set(self.0.value_polls.get() + 1);
        self.0.watch(cx);
        self.0
            .values
            .borrow_mut()
            .pop_front()
            .map_or(Poll::Pending, |value| Poll::Ready(Ok(value)))
    }

    fn begin_close(&mut self) -> Option<Error> {
        self.0.closing.replace(true).then_some(Error::Conflict)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Close<(), Error>> {
        self.0.watch(cx);
        if self.0.can_close.get() {
            Poll::Ready(Close::Closed(()))
        } else {
            Poll::Pending
        }
    }
}

struct Stages {
    pending: VecDeque<(Stage, Rc<Gate>)>,
    admitted: Vec<(Stage, Bounds)>,
}

impl Stages {
    fn poll(
        &mut self,
        pool: &mut Pool<Gated>,
        now: AbsoluteTime,
        resolver: &mut Resolver<'_>,
        checkpoint: Option<&Checkpoint>,
    ) -> Option<Observation<Gated>> {
        pool.poll(
            now,
            |effect, bounds| self.start(effect, bounds),
            resolver,
            checkpoint,
        )
    }

    fn start(&mut self, effect: RefreshEffect<'_>, bounds: Bounds) -> Result<Gated, Error> {
        let stage = match effect {
            RefreshEffect::Get(_) => Stage::Remote,
            RefreshEffect::Store(_) => Stage::Cache,
        };
        let (expected, gate) = self.pending.pop_front().ok_or(Error::Capacity)?;
        if stage != expected {
            return Err(Error::Conflict);
        }
        self.admitted.push((stage, bounds));
        Ok(Gated(gate))
    }
}

#[test]
fn refreshing_one_key_keeps_other_keys_parked_and_rejects_the_old_stage_waker()
-> Result<(), Box<dyn std::error::Error>> {
    let mut instance = gnunet_gns::Instance::new();
    let core = gnunet_gns::Limits::default();
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([23; 32]));
    let mut resolver = Resolver::new(&mut instance, core)?;
    resolver.enable_cache_refresh(true);
    let mut pool = Pool::new(Limits::default())?;
    let Some(Event::Queued { id: first }) = pool.admit(intent(&mut resolver, &zone, "alpha")?)
    else {
        return Err(Error::NotReady.into());
    };
    let Some(Event::Queued { id: second }) = pool.admit(intent(&mut resolver, &zone, "beta")?)
    else {
        return Err(Error::NotReady.into());
    };
    let remote = Rc::new(Gate::default());
    let other = Rc::new(Gate::default());
    let cache = Rc::new(Gate::default());
    let mut provider = Stages {
        pending: [
            (Stage::Remote, remote.clone()),
            (Stage::Remote, other.clone()),
            (Stage::Cache, cache.clone()),
        ]
        .into(),
        admitted: Vec::new(),
    };
    let now = AbsoluteTime::from_micros(RECEIVED_AT);
    let mut cx = Context::from_waker(Waker::noop());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _runtime = runtime.enter();
    for expected in [first, second] {
        assert!(pool.guard(&mut cx).is_none());
        assert!(
            matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Started { id, stage: Stage::Remote, expired: false }) if id == expected)
        );
    }
    assert!(pool.guard(&mut cx).is_none());
    assert!(provider.poll(&mut pool, now, &mut resolver, None).is_none());
    let untouched = other.counts();
    let stale = remote.waker()?;

    let mut wire = [0; 512];
    let len = seal(&zone, "alpha", 3000, &mut wire)?;
    remote.values.borrow_mut().extend([
        Value::Block(OwnedFrame::copy_from(&[0; 4])?),
        Value::Block(OwnedFrame::copy_from(&wire[..len])?),
    ]);
    stale.wake_by_ref();
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        pool.poll_close().is_none(),
        "without a clock only retirement can run"
    );
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Ignored { id, reason: Some(_) }) if id == first)
    );
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Selected { id, expiration: 3000 }) if id == first)
    );
    assert!(remote.closing.get());
    assert_eq!(other.counts(), untouched);

    assert!(pool.guard(&mut cx).is_none());
    assert!(pool.poll_close().is_none());
    remote.can_close.set(true);
    remote.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(pool.poll_close(), Some(Event::Retired { id, stage: Stage::Remote, .. }) if id == first)
    );
    assert!(pool.poll_close().is_none());
    assert!(
        matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Started { id, stage: Stage::Cache, expired: false }) if id == first)
    );
    assert_eq!(provider.admitted[0].1, provider.admitted[2].1);
    assert!(pool.guard(&mut cx).is_none());
    assert!(provider.poll(&mut pool, now, &mut resolver, None).is_none());
    let cache_polls = cache.counts();

    stale.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(provider.poll(&mut pool, now, &mut resolver, None).is_none());
    assert_eq!(cache.counts(), cache_polls);
    assert_eq!(other.counts(), untouched);

    cache.values.borrow_mut().push_back(Value::Stored(1));
    cache.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Stored { id, status: 1 }) if id == first)
    );
    assert_eq!(pool.stats().stored, 1);
    Ok(())
}

#[test]
fn pending_refresh_write_is_refused_after_another_query_witnesses_expiry()
-> Result<(), Box<dyn std::error::Error>> {
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([24; 32]));
    let mut instance = gnunet_gns::Instance::new();
    let mut resolver = Resolver::new(&mut instance, gnunet_gns::Limits::default())?;
    resolver.enable_cache_refresh(true);
    let mut pool = Pool::new(Limits::default())?;
    let Some(Event::Queued { id }) = pool.admit(intent(&mut resolver, &zone, "alpha")?) else {
        return Err(Error::NotReady.into());
    };
    let remote = Rc::new(Gate::default());
    let mut provider = Stages {
        pending: [
            (Stage::Remote, remote.clone()),
            (Stage::Cache, Rc::default()),
        ]
        .into(),
        admitted: Vec::new(),
    };
    let mut cx = Context::from_waker(Waker::noop());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _runtime = runtime.enter();
    let now = AbsoluteTime::from_micros(RECEIVED_AT);
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(
        provider.poll(&mut pool, now, &mut resolver, None),
        Some(Event::Started {
            stage: Stage::Remote,
            ..
        })
    ));
    assert!(pool.guard(&mut cx).is_none());
    assert!(provider.poll(&mut pool, now, &mut resolver, None).is_none());

    let mut wire = [0; 512];
    let len = seal(&zone, "alpha", 3000, &mut wire)?;
    remote
        .values
        .borrow_mut()
        .push_back(Value::Block(OwnedFrame::copy_from(&wire[..len])?));
    remote.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(
        provider.poll(&mut pool, now, &mut resolver, None),
        Some(Event::Selected {
            expiration: 3000,
            ..
        })
    ));
    assert!(pool.poll_close().is_none());

    let query = resolver.lookup(Lookup {
        zone: zone.public_key(),
        name: "alpha",
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 1,
    })?;
    resolver.revoked(resolver.effect(query)?.ok_or(Error::NotReady)?.id, false)?;
    resolver.cached(
        resolver.effect(query)?.ok_or(Error::NotReady)?.id,
        Some(&wire[..len]),
        3001,
    )?;
    assert_eq!(
        resolver.take_result(query)?,
        Some(Err(gnunet_gns::Failure::NotFound))
    );

    remote.can_close.set(true);
    remote.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(
        pool.poll_close(),
        Some(Event::Retired {
            stage: Stage::Remote,
            ..
        })
    ));
    assert!(
        matches!(provider.poll(&mut pool, now, &mut resolver, None), Some(Event::Refused { id: Some(actual), reason: Error::Timeout }) if actual == id)
    );
    assert_eq!(provider.admitted.len(), 1);
    assert!(matches!(pool.poll_close(), Some(Event::Finished { id: done }) if id == done));
    Ok(())
}

#[test]
fn refresh_cache_write_waits_for_its_receipt_without_renewing_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([25; 32]));
    let limits = Limits::default();
    let expiration = RECEIVED_AT + 2 * limits.timeout.0;
    let mut wire = [0; 512];
    let len = seal_records(
        &zone,
        "alpha",
        expiration,
        &[
            RecordData {
                expiration_time: RECEIVED_AT - 1,
                record_type: RecordType::A,
                flags: RecordFlags::NONE,
                data: &[192, 0, 2, 1],
            },
            RecordData {
                expiration_time: expiration,
                record_type: RecordType::A,
                flags: RecordFlags::SHADOW,
                data: &[192, 0, 2, 2],
            },
        ],
        &mut wire,
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                for (path, expire) in [("on-time", false), ("past-bound", true)] {
                    let mut instance = gnunet_gns::Instance::new();
                    let (mut resolver, mut checkpoint) = Checkpoint::open(
                        &mut instance,
                        gnunet_gns::Limits::default(),
                        crate::expiry_checkpoint::Location::Direct(&directory.path().join(path)),
                    )?;
                    resolver.enable_cache_refresh(true);
                    let mut pool = Pool::new(limits)?;
                    let Some(Event::Queued { id }) =
                        pool.admit(intent(&mut resolver, &zone, "alpha")?)
                    else {
                        return Err(Error::NotReady.into());
                    };
                    let remote = Rc::new(Gate::default());
                    remote.can_close.set(true);
                    remote
                        .values
                        .borrow_mut()
                        .push_back(Value::Block(OwnedFrame::copy_from(&wire[..len])?));
                    let cache = Rc::new(Gate::default());
                    cache.can_close.set(true);
                    let mut provider = Stages {
                        pending: [(Stage::Remote, remote), (Stage::Cache, cache)].into(),
                        admitted: Vec::new(),
                    };
                    let mut cx = Context::from_waker(Waker::noop());
                    let now = AbsoluteTime::from_micros(RECEIVED_AT);
                    assert!(pool.guard(&mut cx).is_none());
                    assert!(matches!(
                        provider.poll(&mut pool, now, &mut resolver, Some(&checkpoint)),
                        Some(Event::Started { stage: Stage::Remote, .. })
                    ));
                    let original = provider.admitted[0].1;
                    assert!(pool.guard(&mut cx).is_none());
                    assert!(matches!(
                        provider.poll(&mut pool, now, &mut resolver, Some(&checkpoint)),
                        Some(Event::Selected { id: selected, .. }) if selected == id
                    ));
                    assert!(pool.guard(&mut cx).is_none());
                    assert!(matches!(pool.poll_close(), Some(Event::Retired { .. })));
                    let revision = resolver.expiry_revision();
                    assert!(matches!(checkpoint.eligibility(revision), Eligibility::Pending));
                    assert!(provider.poll(&mut pool, now, &mut resolver, Some(&checkpoint)).is_none());
                    assert_eq!(provider.admitted.len(), 1);
                    assert_eq!(pool.next_until(), Some(original.until()));
                    assert_eq!(pool.next_hard(), Some(original.hard()));

                    poll_fn(|cx| {
                        checkpoint.poll(cx, &mut resolver, false)?;
                        if matches!(checkpoint.eligibility(revision), Eligibility::Committed) {
                            Poll::Ready(Ok::<(), crate::ExpiryCheckpointError>(()))
                        } else {
                            Poll::Pending
                        }
                    }).await?;
                    pool.checkpoint_progress(WakeCutoff::of(Some(&checkpoint)));
                    let at = if expire { original.until() } else { now };
                    let result = provider.poll(&mut pool, at, &mut resolver, Some(&checkpoint));
                    if expire {
                        assert!(matches!(result, Some(Event::Expired { id: actual }) if actual == id));
                        assert_eq!(provider.admitted.len(), 1);
                    } else {
                        assert!(matches!(result, Some(Event::Started { id: actual, stage: Stage::Cache, expired: false }) if actual == id));
                        assert_eq!(provider.admitted[1], (Stage::Cache, original));
                    }
                    pool.begin_close();
                    if !expire {
                        assert!(pool.guard(&mut cx).is_none());
                        assert!(matches!(pool.poll_close(), Some(Event::Retired { stage: Stage::Cache, .. })));
                    }
                    assert!(matches!(pool.poll_close(), Some(Event::Finished { id: done }) if done == id));
                    assert!(pool.is_empty());
                    poll_fn(|cx| {
                        checkpoint.poll(cx, &mut resolver, true)?;
                        if checkpoint.stopped() {
                            Poll::Ready(Ok::<(), crate::ExpiryCheckpointError>(()))
                        } else {
                            Poll::Pending
                        }
                    }).await?;
                }
                Ok(())
            })
            .await?
        })
}

use super::*;
use crate::Shared;
use crate::test_support::{Idle, NoOperation};
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::{Lookup, Policy, RecordType, Resolver};
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_gnsrecord::{RecordData, RecordFlags, serialize};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    task::Waker,
};

const RECEIVED_AT: u64 = 100;

fn seal(zone: &ZoneSecret, name: &str, expiration: u64, wire: &mut [u8]) -> Result<usize, Error> {
    let mut scalars = ['\0'; 32];
    let mut normalized = [0; 32];
    let label = Label::normalize(name, &mut scalars, &mut normalized)?;
    let mut payload = [0; 64];
    let size = serialize(
        &[RecordData {
            expiration_time: expiration,
            record_type: RecordType::A,
            flags: RecordFlags::NONE,
            data: &[192, 0, 2, 1],
        }],
        &mut payload,
    )?;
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
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check the original refresh lifecycle"
)]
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
    let mut pool = Pool::<NoOperation>::new(limits, core)?;
    let mut provider = Idle;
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
        let Some(Event::Expired { id }) = pool.poll(now, &mut provider) else {
            return Err(Error::NotReady.into());
        };
        assert!(matches!(pool.poll_close(), Some(Event::Finished { id: closed }) if closed == id));
    }
    assert!(pool.is_empty());
    assert!(pool.guard(&mut cx).is_none());
    assert!(matches!(pool.admit(later?), Some(Event::Queued { .. })));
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

impl Provider for Stages {
    type Operation = Gated;

    fn start(&mut self, effect: &EffectKind, bounds: Bounds) -> Result<Gated, Error> {
        let stage = match effect {
            EffectKind::Remote { .. } => Stage::Remote,
            EffectKind::CachePut { .. } => Stage::Cache,
            _ => return Err(Error::InvalidInput),
        };
        let (expected, gate) = self.pending.pop_front().ok_or(Error::Capacity)?;
        if stage != expected {
            return Err(Error::Conflict);
        }
        self.admitted.push((stage, bounds));
        Ok(Gated(gate))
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

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check real stage handoff and operation wake identity"
)]
fn refreshing_one_key_keeps_other_keys_parked_and_rejects_the_old_stage_waker()
-> Result<(), Box<dyn std::error::Error>> {
    let mut instance = gnunet_gns::Instance::new();
    let core = gnunet_gns::Limits::default();
    let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([23; 32]));
    let mut resolver = Resolver::new(&mut instance, core)?;
    resolver.enable_cache_refresh(true);
    let mut pool = Pool::new(Limits::default(), core)?;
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
            matches!(pool.poll(now, &mut provider), Some(Event::Started { id, stage: Stage::Remote, expired: false }) if id == expected)
        );
    }
    assert!(pool.guard(&mut cx).is_none());
    assert!(pool.poll(now, &mut provider).is_none());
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
        matches!(pool.poll(now, &mut provider), Some(Event::Ignored { id, reason: Some(_) }) if id == first)
    );
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(pool.poll(now, &mut provider), Some(Event::Selected { id, expiration: 3000 }) if id == first)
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
        matches!(pool.poll(now, &mut provider), Some(Event::Started { id, stage: Stage::Cache, expired: false }) if id == first)
    );
    assert_eq!(provider.admitted[0].1, provider.admitted[2].1);
    assert!(pool.guard(&mut cx).is_none());
    assert!(pool.poll(now, &mut provider).is_none());
    let cache_polls = cache.counts();

    stale.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(pool.poll(now, &mut provider).is_none());
    assert_eq!(cache.counts(), cache_polls);
    assert_eq!(other.counts(), untouched);

    cache.values.borrow_mut().push_back(Value::Stored(1));
    cache.waker()?.wake();
    assert!(pool.guard(&mut cx).is_none());
    assert!(
        matches!(pool.poll(now, &mut provider), Some(Event::Stored { id, status: 1 }) if id == first)
    );
    assert_eq!(pool.stats().stored, 1);
    Ok(())
}

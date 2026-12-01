use super::*;
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gns::EffectKind;
use gnunet_gnscrypto::ZoneSecret;
use gnunet_wire::official::OwnedFrame;
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::Wake,
};

#[derive(Default)]
struct Gate {
    replies: RefCell<VecDeque<Value>>,
    guard_error: Cell<Option<Error>>,
    closing: Cell<bool>,
    closed: Cell<bool>,
    close_step: Cell<Option<Close<(), Error>>>,
    wake: RefCell<Option<Waker>>,
    guards: Cell<usize>,
    values: Cell<usize>,
    retirements: Cell<usize>,
}

impl Gate {
    fn watch(&self, cx: &Context<'_>) {
        *self.wake.borrow_mut() = Some(cx.waker().clone());
    }

    fn notify(&self) {
        if let Some(wake) = self.wake.borrow().as_ref() {
            wake.wake_by_ref();
        }
    }

    fn reply(&self, value: Value) {
        self.replies.borrow_mut().push_back(value);
        self.notify();
    }
}

struct Dependency(Rc<Gate>);

impl Operation for Dependency {
    type Error = Error;
    type Report = ();

    fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Error> {
        self.0.watch(cx);
        self.0.guards.set(self.0.guards.get() + 1);
        self.0.guard_error.take()
    }

    fn poll(&mut self, cx: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Error>> {
        self.0.watch(cx);
        self.0.values.set(self.0.values.get() + 1);
        self.0
            .replies
            .borrow_mut()
            .pop_front()
            .map_or(Poll::Pending, |value| Poll::Ready(Ok(value)))
    }

    fn begin_close(&mut self) -> Option<Error> {
        assert!(!self.0.closing.replace(true));
        None
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Close<(), Error>> {
        assert!(self.0.closing.get());
        self.0.watch(cx);
        self.0.retirements.set(self.0.retirements.get() + 1);
        if let Some(step) = self.0.close_step.take() {
            Poll::Ready(step)
        } else if self.0.closed.get() {
            Poll::Ready(Close::Closed(()))
        } else {
            Poll::Pending
        }
    }
}

struct Dependencies(VecDeque<Rc<Gate>>);

impl Provider for Dependencies {
    type Operation = Dependency;

    fn start(&mut self, effect: &EffectKind, _: Bounds) -> Result<Dependency, Error> {
        if !matches!(
            effect,
            EffectKind::Revocation { .. } | EffectKind::Remote { .. }
        ) {
            return Err(Error::InvalidInput);
        }
        self.0.pop_front().map(Dependency).ok_or(Error::Unavailable)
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

fn observe(
    manager: &mut Manager<'_, Dependencies>,
    now: AbsoluteTime,
    wanted: impl Fn(&Event<'_, Error, ()>) -> bool,
) -> Result<(), Error> {
    for _ in 0..8 {
        match manager.poll(&mut Context::from_waker(Waker::noop()), now) {
            Poll::Ready(Ok(event)) if wanted(&event) => return Ok(()),
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => break,
        }
    }
    Err(Error::NotReady)
}

fn request() -> Lookup<'static> {
    Lookup {
        zone: ZoneKey::new(ZoneKeyType::Edkey, [7; 32]),
        name: "example",
        record_type: RecordType::A,
        policy: Policy::LocalOnly,
        recursion_limit: 10,
    }
}

fn bounds() -> Result<Bounds, Error> {
    Bounds::new(
        AbsoluteTime::from_micros(60_000_000),
        Instant::now() + Duration::from_secs(60),
    )
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check ownership through delayed close and out-of-order deadlines"
)]
fn query_slot_stays_leased_through_native_retirement() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _scope = runtime.enter();
    let left = Rc::new(Gate::default());
    let right = Rc::new(Gate::default());
    let sources = Dependencies([Rc::clone(&left), Rc::clone(&right)].into());
    let limits = Limits {
        queries: 2,
        ..Limits::default()
    };
    let mut instance = Instance::new();
    let mut manager = Manager::new(&mut instance, sources, limits)?;
    let request = request();
    let now = AbsoluteTime::from_micros(0);
    let sooner = AbsoluteTime::from_micros(500);
    let later = AbsoluteTime::from_micros(1000);
    let hard = Instant::now() + Duration::from_secs(60);
    let first_bound = Bounds::new(later, hard)?;
    let second_bound = Bounds::new(sooner, hard + Duration::from_secs(1))?;
    let first = manager.lookup(request, first_bound, now)?;
    let second = manager.lookup(request, second_bound, now)?;
    assert_eq!(manager.next_native_deadline(), Some(first_bound.hard()));
    assert_eq!(manager.next_wakeup(), Some(second_bound.until()));

    let mut foreign_instance = Instance::new();
    let mut foreign = Resolver::new(&mut foreign_instance, limits)?;
    let foreign_query = foreign.lookup(request)?;
    assert_eq!(foreign_query.slot(), first.slot());
    assert_eq!(manager.cancel(foreign_query), Err(Error::Stale));

    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Started { query, .. } if *query == first),
    )?;
    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Started { query, .. } if *query == second),
    )?;
    left.reply(Value::Revocation(true));
    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Observed { query, .. } if *query == first),
    )?;
    assert!(left.closing.get());
    assert_eq!(manager.operations(), 2);
    assert_eq!(manager.take_result(first)?, None);
    assert_eq!(
        manager.lookup(request, first_bound, now),
        Err(Error::WouldBlock)
    );
    assert_eq!(manager.next_native_deadline(), Some(second_bound.hard()));

    left.closed.set(true);
    left.notify();
    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Retired { query, .. } if *query == first),
    )?;
    assert_eq!(manager.take_result(first)?, Some(Err(Failure::Revoked)));
    let replacement = manager.lookup(request, first_bound, now)?;
    assert_eq!(replacement.slot(), first.slot());
    assert_eq!(manager.cancel(first), Err(Error::Stale));

    // The second operation is still in its original slot after the first one
    // was removed. An already latched native failure precedes its UTC timeout.
    right.guard_error.set(Some(Error::Unavailable));
    right.notify();
    assert!(matches!(
        manager.poll_native_guard(&mut Context::from_waker(Waker::noop()))?,
        Some(Event::GuardFailed { query, error: Error::Unavailable, .. }) if query == second
    ));
    observe(
        &mut manager,
        sooner,
        |event| matches!(event, Event::Failed { query, cause: Cause::Protocol(Error::Unavailable), .. } if *query == second),
    )?;
    assert_eq!(manager.take_result(second)?, None);
    right.closed.set(true);
    right.notify();
    observe(
        &mut manager,
        sooner,
        |event| matches!(event, Event::Retired { query, .. } if *query == second),
    )?;
    assert_eq!(
        manager.take_result(second)?,
        Some(Err(Failure::Fault(Error::Unavailable)))
    );
    assert_eq!(manager.next_wakeup(), Some(later));

    observe(
        &mut manager,
        later,
        |event| matches!(event, Event::Expired { query } if *query == replacement),
    )?;
    assert_eq!(
        manager.take_result(replacement)?,
        Some(Err(Failure::Fault(Error::Timeout)))
    );
    assert_eq!(manager.next_wakeup(), None);
    assert_eq!(manager.operations(), 0);
    Ok(())
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check targeted native and canonical polling"
)]
fn guard_only_turn_retains_the_targeted_value_wake() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _scope = runtime.enter();
    let left = Rc::new(Gate::default());
    let right = Rc::new(Gate::default());
    let sources = Dependencies([Rc::clone(&left), Rc::clone(&right)].into());
    let mut instance = Instance::new();
    let mut manager = Manager::new(&mut instance, sources, Limits::default())?;
    let now = AbsoluteTime::from_micros(0);
    let first = manager.lookup(request(), bounds()?, now)?;
    let second = manager.lookup(request(), bounds()?, now)?;
    for original in [first, second] {
        observe(
            &mut manager,
            now,
            |event| matches!(event, Event::Started { query, .. } if *query == original),
        )?;
    }
    let owner = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&owner));
    let mut cx = Context::from_waker(&waker);
    assert!(manager.poll(&mut cx, now).is_pending());
    let sleeping = (left.guards.get(), left.values.get());
    let (right_guards, right_values) = (right.guards.get(), right.values.get());

    right.reply(Value::Revocation(true));
    right.notify();
    assert_eq!(
        owner.0.load(Ordering::Relaxed),
        1,
        "repeated child wakes coalesce"
    );
    assert!(manager.poll_native_guard(&mut cx)?.is_none());
    assert_eq!(right.guards.get(), right_guards + 1);
    assert!(
        manager.poll_close(&mut cx).is_pending(),
        "no canonical sample yet"
    );
    assert_eq!(right.values.get(), right_values);
    assert_eq!(
        owner.0.load(Ordering::Relaxed),
        1,
        "the staged value does not spin"
    );

    assert!(
        matches!(manager.poll(&mut cx, now), Poll::Ready(Ok(Event::Observed { query, .. })) if query == second)
    );
    assert_eq!(right.values.get(), right_values + 1);
    assert_eq!(
        (left.guards.get(), left.values.get()),
        sleeping,
        "unrelated operation stays parked"
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check clock-free close and stale child wake isolation"
)]
fn retirement_keeps_progress_and_invalidates_the_old_waker()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _scope = runtime.enter();
    let old = Rc::new(Gate::default());
    let new = Rc::new(Gate::default());
    let sources = Dependencies([Rc::clone(&old), Rc::clone(&new)].into());
    let mut instance = Instance::new();
    let limits = Limits {
        queries: 1,
        ..Limits::default()
    };
    let mut manager = Manager::new(&mut instance, sources, limits)?;
    let now = AbsoluteTime::from_micros(0);
    let original = manager.lookup(request(), bounds()?, now)?;
    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Started { query, .. } if *query == original),
    )?;
    let owner = Arc::new(WakeCount::default());
    let waker = Waker::from(Arc::clone(&owner));
    let mut cx = Context::from_waker(&waker);
    assert!(manager.poll(&mut cx, now).is_pending());
    let stale = old.wake.borrow().clone().ok_or(Error::NotReady)?;

    old.reply(Value::Revocation(true));
    assert!(
        manager.poll_native_guard(&mut cx)?.is_none(),
        "the old value is staged"
    );
    manager.cancel(original)?;
    old.close_step.set(Some(Close::Activity));
    assert!(
        matches!(manager.poll_close(&mut cx), Poll::Ready(Ok(Event::Retiring { query, .. })) if query == original)
    );
    old.close_step.set(Some(Close::Failed(Error::Unavailable)));
    assert!(
        matches!(manager.poll_close(&mut cx), Poll::Ready(Ok(Event::RetireFailed { query, error: Error::Unavailable, .. })) if query == original)
    );
    assert!(
        manager.poll_close(&mut cx).is_pending(),
        "close is parked until woken"
    );
    assert!(manager.poll_close(&mut cx).is_pending());
    assert_eq!(
        old.retirements.get(),
        3,
        "pending closes are not polled again"
    );
    old.closed.set(true);
    old.notify();
    assert!(
        matches!(manager.poll_close(&mut cx), Poll::Ready(Ok(Event::Retired { query, .. })) if query == original)
    );
    assert_eq!(
        manager.take_result(original)?,
        Some(Err(Failure::Cancelled))
    );

    let successor = manager.lookup(request(), bounds()?, now)?;
    assert_eq!(successor.slot(), original.slot());
    observe(
        &mut manager,
        now,
        |event| matches!(event, Event::Started { query, .. } if *query == successor),
    )?;
    assert!(manager.poll(&mut cx, now).is_pending());
    let wake_count = owner.0.load(Ordering::Relaxed);
    let guard_count = new.guards.get();
    stale.wake();
    assert_eq!(owner.0.load(Ordering::Relaxed), wake_count);
    assert!(manager.poll(&mut cx, now).is_pending());
    assert_eq!(
        new.guards.get(),
        guard_count,
        "old waker cannot schedule the successor"
    );
    assert_eq!(new.values.get(), 1);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check that a rejected remote candidate leaves the same GET ready"
)]
fn rejected_candidate_repolls_the_original_remote_get() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _scope = runtime.enter();
    let revoke = Rc::new(Gate::default());
    let remote = Rc::new(Gate::default());
    let sources = Dependencies([Rc::clone(&revoke), Rc::clone(&remote)].into());
    let mut instance = Instance::new();
    let limits = Limits {
        cache: false,
        ..Limits::default()
    };
    let mut manager = Manager::new(&mut instance, sources, limits)?;
    let now = AbsoluteTime::from_micros(0);
    let query = manager.lookup(
        Lookup {
            zone: ZoneSecret::Edkey(EdkeySecret::from_seed([7; 32])).public_key(),
            policy: Policy::CacheThenRemote,
            ..request()
        },
        bounds()?,
        now,
    )?;
    observe(&mut manager, now, |event| {
        matches!(event, Event::Started { .. })
    })?;
    revoke.closed.set(true);
    revoke.reply(Value::Revocation(false));
    observe(&mut manager, now, |event| {
        matches!(event, Event::Observed { .. })
    })?;
    observe(&mut manager, now, |event| {
        matches!(event, Event::Started { .. })
    })?;
    remote
        .replies
        .borrow_mut()
        .extend([Value::Block(OwnedFrame::new(Vec::new())), Value::End]);
    remote.closed.set(true);
    observe(&mut manager, now, |event| {
        matches!(event, Event::Ignored { .. })
    })?;
    // Like a stream, a ready candidate need not register another wake.
    observe(&mut manager, now, |event| {
        matches!(event, Event::Observed { .. })
    })?;
    observe(&mut manager, now, |event| {
        matches!(event, Event::Retired { .. })
    })?;
    assert_eq!(remote.values.get(), 2);
    assert_eq!(manager.take_result(query)?, Some(Err(Failure::NotFound)));
    Ok(())
}

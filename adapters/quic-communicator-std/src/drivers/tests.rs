use super::*;
use std::{
    future::poll_fn,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Poll, Wake, Waker},
    time::Duration,
};

type Test = Result<(), Box<dyn std::error::Error>>;

struct Dropped(Arc<AtomicUsize>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn install(
    drivers: &mut Drivers,
    polls: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
) -> Result<Id, Box<dyn std::error::Error>> {
    install_future(drivers, observed_pending(polls, drops))
}

fn observed_pending(
    polls: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
) -> impl Future<Output = ()> + Send {
    let held = Dropped(drops);
    async move {
        let _held = held;
        polls.fetch_add(1, Ordering::Relaxed);
        std::future::pending::<()>().await;
    }
}

fn install_future(
    drivers: &mut Drivers,
    future: impl Future<Output = ()> + Send + 'static,
) -> Result<Id, Box<dyn std::error::Error>> {
    let (id, ()) = drivers
        .reserve()?
        .construct(|runtime| {
            runtime.spawn(Box::pin(future));
            Ok::<(), ()>(())
        })
        .map_err(|_| "original reserved driver admission failed")?;
    Ok(id)
}

#[test]
fn a_sparse_turn_polls_each_original_future_once_and_retains_completed_capacity() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(2, gate)?;
    let polls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let live = install(&mut drivers, polls.clone(), drops.clone())?;
    let middle = install(&mut drivers, polls.clone(), drops.clone())?;
    let last = install(&mut drivers, polls.clone(), drops.clone())?;
    if !drivers.cancel(&middle)? || !matches!(drivers.reserve(), Err(Error::Capacity)) {
        return Err("a completed driver ceded capacity before its owner retired it".into());
    }
    drivers.retire_done(&middle)?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut guarded = 0;
    if drivers.poll_turn(&mut cx, || {
        guarded += 1;
        Ok::<(), Error>(())
    })? || guarded != 2
        || polls.load(Ordering::Relaxed) != 2
    {
        return Err("one sparse turn failed to guard and poll each retained future once".into());
    }
    for id in [&live, &last] {
        if !drivers.cancel(id)? {
            return Err("compaction retired the wrong original driver".into());
        }
        drivers.retire_done(id)?;
    }
    if drivers.retained() != 0 || drops.load(Ordering::Relaxed) != 3 {
        return Err("retired drivers or their storage rows remain owned".into());
    }
    Ok(())
}

#[test]
fn original_expiry_drops_without_poll_and_cannot_cross_ticket_reuse() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(1, gate)?;
    let polls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let old = install(&mut drivers, polls.clone(), drops.clone())?;
    let mut cx = Context::from_waker(Waker::noop());
    drivers.poll_turn(&mut cx, || Ok::<(), Error>(()))?;
    let expired = Instant::now() - Duration::from_micros(1);
    drivers.retire_at(&old, expired)?;
    drivers.retire_at(&old, Instant::now() + Duration::from_secs(30))?;
    if !drivers.poll_turn(&mut cx, || Ok::<(), Error>(()))?
        || polls.load(Ordering::Relaxed) != 1
        || drops.load(Ordering::Relaxed) != 1
        || !drivers.was_canceled(&old)?
    {
        return Err("expired original driver was polled or not dropped".into());
    }
    drivers.retire_done(&old)?;
    let fresh = install(&mut drivers, polls.clone(), drops.clone())?;
    if fresh == old || drivers.retire_at(&old, expired).is_ok() {
        return Err("old driver ticket regained authority".into());
    }
    if drivers.poll_turn(&mut cx, || Ok::<(), Error>(()))? || polls.load(Ordering::Relaxed) != 2 {
        return Err("retired deadline crossed into fresh driver".into());
    }
    drivers.cancel(&fresh)?;
    drivers.retire_done(&fresh)?;
    if drops.load(Ordering::Relaxed) != 2 {
        return Err("original future resources survived actual cancellation".into());
    }
    Ok(())
}

#[derive(Default)]
struct Seen {
    polls: AtomicUsize,
    waker: OnceLock<Waker>,
}

impl Seen {
    fn future(self: &Arc<Self>) -> impl Future<Output = ()> + Send + use<> {
        let observed = self.clone();
        poll_fn(move |cx| {
            observed.waker.get_or_init(|| cx.waker().clone());
            observed.polls.fetch_add(1, Ordering::Relaxed);
            Poll::Pending
        })
    }
}

#[derive(Default)]
struct OwnerWakes(AtomicUsize);

impl Wake for OwnerWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn idle_turns_skip_drivers_and_coalesced_wakes_reach_the_current_owner() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(2, gate)?;
    let first = Arc::new(Seen::default());
    let second = Arc::new(Seen::default());
    install_future(&mut drivers, first.future())?;
    install_future(&mut drivers, second.future())?;
    let original_owner = Arc::new(OwnerWakes::default());
    let original_waker = Waker::from(original_owner.clone());
    let guard = || Ok::<(), Error>(());
    drivers.poll_turn(&mut Context::from_waker(&original_waker), guard)?;

    let owner = Arc::new(OwnerWakes::default());
    let waker = Waker::from(owner.clone());
    let mut cx = Context::from_waker(&waker);
    drivers.poll_turn(&mut cx, guard)?;
    if first.polls.load(Ordering::Relaxed) != 1 || second.polls.load(Ordering::Relaxed) != 1 {
        return Err("a caller turn without backend readiness repolled a driver".into());
    }
    let first_wake = first.waker.get().ok_or("first driver did not arm")?;
    let second_wake = second.waker.get().ok_or("second driver did not arm")?;
    if !first_wake.will_wake(second_wake) {
        return Err("drivers sharing the UDP socket registered different wakers".into());
    }
    first_wake.wake_by_ref();
    second_wake.wake_by_ref();
    if original_owner.0.load(Ordering::Relaxed) != 0 || owner.0.load(Ordering::Relaxed) != 1 {
        return Err(
            "coalesced backend readiness did not wake the current owner exactly once".into(),
        );
    }
    drivers.poll_turn(&mut cx, guard)?;
    drivers.poll_turn(&mut cx, guard)?;
    if first.polls.load(Ordering::Relaxed) != 2 || second.polls.load(Ordering::Relaxed) != 2 {
        return Err("coalesced readiness failed to give both drivers exactly one turn".into());
    }
    drivers.force_drop();
    first_wake.wake_by_ref();
    if owner.0.load(Ordering::Relaxed) != 1 {
        return Err("a closed readiness latch woke the former owner".into());
    }
    Ok(())
}

#[test]
fn self_wake_schedules_the_next_turn() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(1, gate)?;
    let polls = Arc::new(AtomicUsize::new(0));
    let observed = polls.clone();
    install_future(
        &mut drivers,
        poll_fn(move |cx| {
            if observed.fetch_add(1, Ordering::Relaxed) == 0 {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }),
    )?;
    let mut cx = Context::from_waker(Waker::noop());
    let guard = || Ok::<(), Error>(());
    drivers.poll_turn(&mut cx, guard)?;
    if polls.load(Ordering::Relaxed) != 1 {
        return Err("self-wake ran again in the same turn".into());
    }
    drivers.poll_turn(&mut cx, guard)?;
    drivers.poll_turn(&mut cx, guard)?;
    if polls.load(Ordering::Relaxed) != 2 {
        return Err("self-wake was lost or repeatedly polled".into());
    }
    Ok(())
}

#[test]
fn constructor_refusals_preserve_whether_a_driver_actually_spawned() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(1, gate)?;
    if !matches!(
        drivers
            .reserve()?
            .construct(|_| Err::<(), _>(Error::InvalidInput)),
        Err(Construct::Backend(Error::InvalidInput))
    ) || !matches!(
        drivers.reserve()?.construct(|_| Ok::<_, Error>(7)),
        Err(Construct::MissingDriver(7))
    ) || drivers.retained() != 0
    {
        return Err("a constructor without a future consumed a retained slot".into());
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let held = Dropped(drops.clone());
    let Err(Construct::Spawned {
        id,
        error: Error::InvalidInput,
    }) = drivers.reserve()?.construct(|runtime| {
        runtime.spawn(Box::pin(async move {
            let _held = held;
            std::future::pending::<()>().await;
        }));
        Err::<(), _>(Error::InvalidInput)
    })
    else {
        return Err("a spawned failure lost the ticket or the backend error".into());
    };
    if drivers.done(&id)? || drops.load(Ordering::Relaxed) != 0 {
        return Err("the captured driver was not retained for teardown".into());
    }
    if drivers.force_drop() != 1 || drops.load(Ordering::Relaxed) != 1 {
        return Err("teardown did not force-drop the captured future exactly once".into());
    }
    Ok(())
}

#[test]
fn duplicate_constructor_spawns_are_released_without_admission() -> Test {
    let gate = crate::socket::Gate::new(Instant::now() + Duration::from_secs(60));
    let mut drivers = Drivers::new(1, gate)?;
    let polls = Arc::new(AtomicUsize::new(0));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut drops_during_construction = 0;
    let result = drivers.reserve()?.construct(|runtime| {
        runtime.spawn(Box::pin(observed_pending(polls.clone(), drops.clone())));
        runtime.spawn(Box::pin(observed_pending(polls.clone(), drops.clone())));
        drops_during_construction = drops.load(Ordering::Relaxed);
        Ok::<(), Error>(())
    });
    if !matches!(result, Err(Construct::Protocol(Error::Conflict)))
        || drops_during_construction != 0
        || drops.load(Ordering::Relaxed) != 2
        || polls.load(Ordering::Relaxed) != 0
        || drivers.retained() != 0
    {
        return Err(
            "a conflicting handoff did not release both unpolled futures after construction".into(),
        );
    }
    let recovered = install(&mut drivers, polls.clone(), drops.clone())?;
    let mut cx = Context::from_waker(Waker::noop());
    drivers.poll_turn(&mut cx, || Ok::<(), Error>(()))?;
    if !drivers.cancel(&recovered)?
        || drops.load(Ordering::Relaxed) != 3
        || polls.load(Ordering::Relaxed) != 1
    {
        return Err("the driver owner did not recover after a conflicting handoff".into());
    }
    Ok(())
}

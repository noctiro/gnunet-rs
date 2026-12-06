
use super::{Delivery, LookupId, MonoInstant, Queries};
use crate::storage::{Geometry, Store};
use gnunet_client::resolver::{Family, Request, WireId};
use gnunet_resolver_service_core::{
    owner::{ClientId, Effect, Resolver, Scratch},
    storage::Limits,
};
use gnunet_types::Error;
use std::{
    cell::RefCell,
    io,
    net::Ipv4Addr,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

type Outcome = io::Result<Ipv4Addr>;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const LIMITS: Limits = Limits {
    max_name_bytes: 255,
    max_record_bytes: 65535,
    cname_hops: 4,
};

#[derive(Default)]
struct State {
    result: Option<Outcome>,
    polls: usize,
    wake: Option<Waker>,
}

#[derive(Clone, Default)]
struct RequestPort(Rc<RefCell<State>>);

impl Future for RequestPort {
    type Output = Outcome;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut state = self.0.borrow_mut();
        state.polls += 1;
        if let Some(result) = state.result.take() {
            Poll::Ready(result)
        } else {
            state.wake = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl RequestPort {
    fn publish(&self, result: Outcome) {
        let wake = {
            let mut state = self.0.borrow_mut();
            state.result = Some(result);
            state.wake.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    fn polls(&self) -> usize {
        self.0.borrow().polls
    }
}

fn stores(lookups: usize) -> Result<[Store; 2], Error> {
    let geometry = Geometry {
        lookups,
        ..Geometry::default()
    };
    Ok([Store::new_system(geometry)?, Store::new_system(geometry)?])
}

fn issue<'a>(
    core: &mut Resolver<'a>,
    stage: &mut Scratch<'a>,
    client: ClientId,
    now: u32,
) -> Result<(LookupId, MonoInstant), Error> {
    let request = Request::forward(WireId::from_native(now), Family::Any, b"localhost")?;
    let lookup = core
        .request_system(stage, client, request, MonoInstant(u64::from(now)))?
        .ok_or(Error::NotReady)?;
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartSystemQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    let deadline = query.deadline;
    core.system_admitted(lookup)?;
    core.release_effect(ticket)?;
    Ok((lookup, deadline))
}

fn insert(
    queries: &mut Queries<RequestPort>,
    (lookup, deadline): (LookupId, MonoInstant),
    request: &RequestPort,
) -> io::Result<()> {
    queries.insert(lookup, deadline, || Ok(request.clone()))
}

#[test]
fn blocked_output_still_advances_only_ready_flights_and_retains_replies() -> TestResult {
    let [mut store, mut staging] = stores(2)?;
    let mut core = Resolver::new(store.buffers(), LIMITS, 1)?;
    let mut stage = core.make_scratch(staging.buffers())?;
    let client = core.connect()?;
    let first = issue(&mut core, &mut stage, client, 0)?;
    let second = issue(&mut core, &mut stage, client, 1)?;
    let mut queries = Queries::new(2)?;
    let a = RequestPort::default();
    let other = RequestPort::default();
    insert(&mut queries, first, &a)?;
    insert(&mut queries, second, &other)?;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(queries.poll(cx, Delivery::Blocked).is_pending());

    assert_eq!((a.polls(), other.polls()), (1, 1));
    a.publish(Ok(Ipv4Addr::LOCALHOST));
    assert!(queries.poll(cx, Delivery::Blocked).is_pending());
    assert!(queries.completed().is_none());
    assert_eq!(queries.next_deadline(), Some(first.1));

    assert!(queries.poll(cx, Delivery::Available).is_ready());
    let (lookup, reply) = queries.completed().ok_or(Error::NotReady)?;
    assert_eq!(lookup, first.0);
    assert_eq!(reply.as_ref().ok(), Some(&Ipv4Addr::LOCALHOST));
    assert_eq!((a.polls(), other.polls()), (2, 1));

    other.publish(Err(io::ErrorKind::TimedOut.into()));
    assert!(queries.poll(cx, Delivery::Blocked).is_pending());
    assert_eq!(other.polls(), 2);
    assert_eq!(queries.completed().map(|(lookup, _)| lookup), Some(first.0));
    queries.release_completed();
    assert!(queries.poll(cx, Delivery::Available).is_ready());
    let (lookup, reply) = queries.completed().ok_or(Error::NotReady)?;
    assert_eq!(lookup, second.0);
    assert_eq!(
        reply.as_ref().err().map(io::Error::kind),
        Some(io::ErrorKind::TimedOut)
    );
    queries.release_completed();
    assert_eq!(queries.next_deadline(), None);
    Ok(())
}

#[test]
fn timeout_and_late_callbacks_leave_reused_owners_alone() -> TestResult {
    let [mut store, mut staging] = stores(1)?;
    let mut core = Resolver::new(store.buffers(), LIMITS, 1)?;
    let mut stage = core.make_scratch(staging.buffers())?;
    let client = core.connect()?;
    let original = issue(&mut core, &mut stage, client, 0)?;
    let mut queries = Queries::new(1)?;
    let retired = RequestPort::default();
    insert(&mut queries, original, &retired)?;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(queries.poll(cx, Delivery::Available).is_pending());
    queries.expire(original.1);
    assert_eq!(queries.next_deadline(), None);
    assert_eq!(core.tick(&mut stage, original.1)?, 1);
    while let Some(ticket) = core.take_effect()? {
        core.release_effect(ticket)?;
    }

    let next = issue(&mut core, &mut stage, client, 1)?;
    assert_eq!(next.0.resource_id().index, original.0.resource_id().index);
    assert_ne!(next.0, original.0);
    let live = RequestPort::default();
    insert(&mut queries, next, &live)?;
    assert!(queries.poll(cx, Delivery::Available).is_pending());
    queries.cancel(original.0);
    retired.publish(Ok(Ipv4Addr::UNSPECIFIED));
    assert!(queries.poll(cx, Delivery::Available).is_pending());
    assert_eq!(live.polls(), 1);
    assert_eq!(queries.next_deadline(), Some(next.1));

    live.publish(Ok(Ipv4Addr::LOCALHOST));
    assert!(queries.poll(cx, Delivery::Available).is_ready());
    assert_eq!(queries.completed().map(|(lookup, _)| lookup), Some(next.0));
    queries.expire(MonoInstant(next.1.0 - 1));
    assert_eq!(queries.completed().map(|(lookup, _)| lookup), Some(next.0));
    queries.expire(next.1);
    assert!(queries.completed().is_none());
    assert!(queries.poll(cx, Delivery::Available).is_pending());
    Ok(())
}

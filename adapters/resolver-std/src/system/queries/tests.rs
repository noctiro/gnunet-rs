#![expect(
    clippy::panic_in_result_fn,
    reason = "Check the lookup and readiness ownership across async turns"
)]

use super::{Answer, Delivery, Flight, LookupId, MonoInstant, Outcome, Queries};
use crate::storage::{Geometry, Store};
use gnunet_client::resolver::{Family, Request, WireId};
use gnunet_resolver_service_core::{
    owner::{ClientId, Effect, Resolver, Scratch, SystemAnswer},
    storage::Limits,
};
use gnunet_types::Error;
use std::{
    cell::RefCell,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    rc::Rc,
    task::{Context, Poll, Waker},
};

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

impl RequestPort {
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Outcome> {
        let mut state = self.0.borrow_mut();
        state.polls += 1;
        if let Some(result) = state.result.take() {
            Poll::Ready(result)
        } else {
            state.wake = Some(cx.waker().clone());
            Poll::Pending
        }
    }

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
    requests: [Option<RequestPort>; 2],
) -> io::Result<()> {
    queries.insert(lookup, deadline, || {
        Ok(Flight {
            requests,
            answers: [Vec::new(), Vec::new()],
            failed: false,
        })
    })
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
    let aaaa = RequestPort::default();
    let other = RequestPort::default();
    insert(&mut queries, first, [Some(a.clone()), Some(aaaa.clone())])?;
    insert(&mut queries, second, [Some(other.clone()), None])?;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(
        queries
            .poll_with(cx, Delivery::Blocked, RequestPort::poll)
            .is_pending()
    );

    aaaa.publish(Ok(vec![Answer::V6(Ipv6Addr::LOCALHOST)]));
    assert!(
        queries
            .poll_with(cx, Delivery::Blocked, RequestPort::poll)
            .is_pending()
    );
    assert_eq!((a.polls(), aaaa.polls(), other.polls()), (2, 2, 1));
    a.publish(Ok(vec![Answer::V4(Ipv4Addr::LOCALHOST)]));
    assert!(
        queries
            .poll_with(cx, Delivery::Blocked, RequestPort::poll)
            .is_pending()
    );
    assert!(queries.completed().is_none());
    assert_eq!(queries.next_deadline(), Some(first.1));

    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_ready()
    );
    let reply = queries.completed().ok_or(Error::NotReady)?;
    assert_eq!(reply.lookup(), first.0);
    assert!(!reply.failed());
    assert!(reply.answers().eq([
        SystemAnswer::V4(Ipv4Addr::LOCALHOST),
        SystemAnswer::V6(Ipv6Addr::LOCALHOST),
    ]));

    other.publish(Err(io::ErrorKind::TimedOut.into()));
    assert!(
        queries
            .poll_with(cx, Delivery::Blocked, RequestPort::poll)
            .is_pending()
    );
    assert_eq!(other.polls(), 2);
    assert_eq!(
        queries.completed().map(|reply| reply.lookup()),
        Some(first.0)
    );
    queries.release_completed();
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_ready()
    );
    let reply = queries.completed().ok_or(Error::NotReady)?;
    assert_eq!(reply.lookup(), second.0);
    assert!(reply.failed());
    assert!(reply.answers().next().is_none());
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
    insert(&mut queries, original, [Some(retired.clone()), None])?;
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_pending()
    );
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
    insert(&mut queries, next, [Some(live.clone()), None])?;
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_pending()
    );
    queries.cancel(original.0);
    retired.publish(Ok(vec![Answer::V4(Ipv4Addr::UNSPECIFIED)]));
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_pending()
    );
    assert_eq!(live.polls(), 1);
    assert_eq!(queries.next_deadline(), Some(next.1));

    live.publish(Ok(vec![Answer::V4(Ipv4Addr::LOCALHOST)]));
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_ready()
    );
    assert_eq!(
        queries.completed().map(|reply| reply.lookup()),
        Some(next.0)
    );
    queries.expire(MonoInstant(next.1.0 - 1));
    assert_eq!(
        queries.completed().map(|reply| reply.lookup()),
        Some(next.0)
    );
    queries.expire(next.1);
    assert!(queries.completed().is_none());
    assert!(
        queries
            .poll_with(cx, Delivery::Available, RequestPort::poll)
            .is_pending()
    );
    Ok(())
}

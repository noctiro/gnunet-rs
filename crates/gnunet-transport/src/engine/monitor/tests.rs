use super::*;
use gnunet_wire::official::communicator::{
    Characteristics, Queue, Request as Communicator, Response as Callback,
};

struct Local;

impl Signer for Local {
    fn identity(&self) -> PeerId {
        PeerId([1; 32])
    }

    fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
        Err(Error::Unsupported)
    }
}

impl Entropy for Local {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(11);
        Ok(())
    }
}

fn check(condition: bool) -> Result<(), Error> {
    condition.then_some(()).ok_or(Error::Conflict)
}

fn communicate(engine: &mut Engine, id: &ClientId, request: Communicator<'_>) -> Result<(), Error> {
    let mut buffer = [0; 128];
    let n = request.encode(&mut buffer)?;
    check(engine.receive(id, &buffer[..n], 1, &mut Local, &mut Local)? == ReceiveOutcome::Accepted)
}

fn communicator(engine: &mut Engine) -> Result<ClientId, Error> {
    let id = engine.accept()?;
    communicate(
        engine,
        &id,
        Communicator::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"tcp",
        },
    )?;
    Ok(id)
}

fn setup(
    engine: &mut Engine,
    owner: &ClientId,
    queue: Queue,
    address: &[u8],
) -> Result<u32, Error> {
    communicate(engine, owner, Communicator::QueueSetup(queue, address))?;
    let Some(Output::Frame { client, bytes }) = engine.output() else {
        return Err(Error::NotFound);
    };
    let Callback::Send(id, _, peer, message) = Callback::decode(&bytes)? else {
        return Err(Error::Malformed);
    };
    check(client == *owner && id == queue.id && peer == queue.peer)?;
    u32::try_from(message.len()).map_err(|_| Error::Overflow)
}

fn subscribe(engine: &mut Engine, one_shot: bool, peer: [u8; 32]) -> Result<ClientId, Error> {
    let mut input = [0; wire::REQUEST_BYTES];
    let id = engine.accept()?;
    Request::Monitor { one_shot, peer }.encode(&mut input)?;
    check(engine.receive(&id, &input, 1, &mut Local, &mut Local)? == ReceiveOutcome::Accepted)?;
    Ok(id)
}

fn output(
    engine: &mut Engine,
    reader: &ClientId,
    expected: impl FnOnce(Response<'_>) -> bool,
) -> Result<(), Error> {
    let Some(Output::Frame { client, bytes }) = engine.output() else {
        return Err(Error::NotFound);
    };
    check(client == *reader && expected(Response::decode(&bytes)?))
}

#[test]
fn monitor_reports_original_removal_before_changes_and_keeps_exact_queue_counts()
-> Result<(), Error> {
    let mut engine = Engine::new(Local.identity(), Limits::default())?;
    let first = communicator(&mut engine)?;
    let second = communicator(&mut engine)?;
    let a = Queue {
        id: 1,
        peer: [2; 32],
        network: 1,
        mtu: 1024,
        length: u64::MAX,
        priority: 0,
        status: 0,
    };
    let b = Queue { id: 2, ..a };
    let a_bytes = setup(&mut engine, &first, a, b"tcp-first")?;
    let b_bytes = setup(&mut engine, &second, b, b"tcp-second")?;
    let reader = subscribe(&mut engine, false, [0; 32])?;
    for (address, bytes) in [
        (b"tcp-first".as_slice(), a_bytes),
        (b"tcp-second".as_slice(), b_bytes),
    ] {
        output(&mut engine, &reader, |response| {
            matches!(response, Response::Monitor(m) if m.peer == a.peer && m.address == address
                && m.pending_messages == 1 && m.pending_bytes == bytes)
        })?;
    }
    check(engine.output().is_none())?;

    // Close the newer queue, then publish a change to the original first queue
    // before draining any reports. Both queues have the same peer selector.
    engine.close(&second)?;
    communicate(
        &mut engine,
        &first,
        Communicator::QueueUpdate(Queue { status: 1, ..a }),
    )?;
    output(&mut engine, &reader, |response| {
        matches!(response, Response::Monitor(m) if m.address == b"tcp-second" && m.status == -1
            && m.pending_messages == 0 && m.pending_bytes == 0)
    })?;
    output(&mut engine, &reader, |response| {
        matches!(response, Response::Monitor(m) if m.address == b"tcp-first" && m.status == 1
            && m.pending_messages == 1 && m.pending_bytes == a_bytes)
    })?;
    check(engine.output().is_none())?;

    engine.close(&reader)?;
    let absent = subscribe(&mut engine, true, [3; 32])?;
    output(&mut engine, &absent, |response| {
        response == Response::MonitorEnd
    })?;
    let exact = subscribe(&mut engine, true, a.peer)?;
    output(&mut engine, &exact, |response| {
        matches!(response, Response::Monitor(m) if m.address == b"tcp-first" && m.status == 1
            && m.pending_messages == 1 && m.pending_bytes == a_bytes)
    })?;
    output(&mut engine, &exact, |response| {
        response == Response::MonitorEnd
    })?;
    check(engine.output().is_none())
}

#[test]
fn monitor_fanout_shares_wire_bytes_and_retires_only_the_full_subscriber() -> Result<(), Error> {
    let mut engine = Engine::new(Local.identity(), Limits::default())?;
    let slow = engine.accept()?;
    let first = engine.accept()?;
    let second = engine.accept()?;
    let peer = PeerId([7; 32]);
    let report = Monitor {
        peer: peer.0,
        network: 1,
        status: 0,
        last_validation: 0,
        valid_until: 0,
        next_validation: 0,
        rtt: 0,
        pending_messages: 0,
        pending_bytes: 0,
        address: b"tcp-monitor",
    };
    let mut book = Book::new(Limits::default())?;
    book.budget.bytes = 2 * Response::Monitor(report).encoded_len()?;
    for client in [&slow, &first, &second] {
        book.admit(client.clone(), peer, true, None, Pending::new(book.budget))?;
    }

    for status in -1..=1 {
        let updated = Monitor { status, ..report };
        Book::broadcast(&mut book.subscribers, updated);
        let mut next = |index: usize| {
            let Some(FrameStorage::Shared(frame)) = book.subscribers[index].pending.pop() else {
                return Err(Error::NotFound);
            };
            assert_eq!(Response::decode(frame.bytes())?, Response::Monitor(updated));
            Ok(frame)
        };
        assert!(next(1)?.ptr_eq(&next(2)?));
    }
    assert_eq!(book.subscribers[0].failed, Some(Error::Capacity));
    assert!(book.subscribers[0].pending.pop().is_none());
    for subscriber in &book.subscribers[1..] {
        assert_eq!(subscriber.failed, None);
    }
    book.close(&second);
    Book::broadcast(&mut book.subscribers, report);
    assert!(matches!(
        book.output(),
        Some(Output::Frame {
            client,
            bytes: FrameStorage::Unique(_),
        }) if client == first
    ));
    Ok(())
}

#[test]
fn link_projection_assumes_only_a_validated_request_and_preserves_provider_failure()
-> Result<(), Error> {
    let mut engine = Engine::new(Local.identity(), Limits::default())?;
    let monitor = subscribe(&mut engine, false, [0; 32])?;
    let client = engine.accept()?;
    let mut bytes = [0; wire::REQUEST_BYTES];
    let peer = [7; 32];
    let size = Request::Links {
        include_unconfirmed: false,
        peer,
    }
    .encode(&mut bytes)?;
    let bytes = &bytes[..size];
    let times = Times::shared_coordinate(9);
    let mut projected = false;
    let result = engine.receive_links_at(&monitor, bytes, times, &Local, |_, _| {
        projected = true;
        Ok(Links::direct())
    });
    assert!(matches!(result, Err(Error::PermissionDenied)));
    assert!(!projected);
    let before = engine.monotonic_now();
    let result = engine.receive_links_at(&client, bytes, times, &Local, |_, selected| {
        assert_eq!(selected, PeerId(peer));
        Err(Error::NotReady)
    });
    assert!(matches!(result, Err(Error::NotReady)));
    assert_eq!(engine.monotonic_now(), before);
    assert!(engine.output().is_none());
    assert_eq!(
        engine.receive_links_at(&client, bytes, times, &Local, |_, _| Ok(Links::direct()))?,
        ReceiveOutcome::Accepted
    );
    output(&mut engine, &client, |response| {
        response == Response::LinksEnd
    })
}

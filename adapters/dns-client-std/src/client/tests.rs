//! Original callback capacity, expiry and reply order without an attached socket.
use super::*;
use gnunet_service_runtime::clock::SystemClock;

fn client(owner: &Instance, limits: Limits) -> Result<Client<'_>, Error> {
    let mut client = Client::new(
        owner,
        EndpointSource::unix_with_clock(
            std::path::PathBuf::from("dns-client-schedule-fixture"),
            Arc::new(SystemClock),
        ),
        ipc::POST_RESOLUTION,
        limits,
    )?;
    client.epoch = Some(Epoch {
        owner,
        allocation: client.allocation,
        serial: next_serial(&mut client.next)?,
    });
    Ok(client)
}

fn admit<'a>(
    client: &mut Client<'a>,
    id: u8,
    until: u64,
    hard: Instant,
) -> Result<Request<'a>, Fault> {
    let key = client.callbacks.reserve([id; 8])?.insert(
        next_serial(&mut client.next)?,
        NonZeroU64::new(until).ok_or(Fault::InvalidInput)?,
        hard,
    );
    Ok(Request {
        epoch: client.epoch.ok_or(Fault::NotReady)?,
        key,
    })
}

fn reply(client: &mut Client<'_>, key: Key, decision: ipc::Decision<'_>) -> Result<(), Fault> {
    client
        .callbacks
        .reply(key, decision, || Ok(1))
        .map_err(|refusal| match refusal {
            ReplyRefusal::Protocol(error) | ReplyRefusal::Clock(error) => error,
        })
}

fn queue(client: &mut Client<'_>) -> Result<(Key, OwnedFrame), Fault> {
    let mut output = None;
    client.callbacks.queue_reply(|key, frame| {
        output = Some((key, frame));
        Ok(())
    })?;
    output.ok_or(Fault::NotReady)
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Original callback tokens, budgets and deadlines are the regression contract"
)]
fn full_reply_budget_preserves_expired_drops_and_other_callbacks() -> Result<(), Error> {
    let owner = Instance::new();
    let mut client = client(
        &owner,
        Limits {
            requests: 3,
            frame_bytes: 64,
            source_bytes: 32,
            ..Limits::default()
        },
    )?;
    let hard = Instant::now() + Duration::from_secs(60);
    let first = admit(&mut client, 2, 2, hard)?;
    let live = admit(&mut client, 3, 50, hard)?;
    let last = admit(&mut client, 4, 4, hard)?;
    reply(&mut client, live.key, ipc::Decision::Answer(&[7; 16]))?;
    assert!(
        client
            .read(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );

    assert!(client.expire(10)?.is_none());
    let drain = client.callbacks.next_native().ok_or(Fault::NotReady)?;
    assert!(drain <= hard);
    assert_eq!(client.epoch(), Some(first.epoch()));
    assert!(matches!(
        client.reply(last, ipc::Decision::Forward),
        Err(Error::Protocol(Fault::Deadline))
    ));

    let (key, frame) = queue(&mut client)?;
    assert_eq!(key, live.key);
    assert!(
        matches!(ipc::Request::decode(frame.bytes())?, ipc::Request::Reply { decision: ipc::Decision::Answer(answer), .. } if answer == [7; 16])
    );
    client.callbacks.written(key, frame.len(), true)?;

    // Neither the restored source budget nor a backward clock rebases a drain.
    assert_eq!(client.expire(1)?, Some(first));
    assert_eq!(client.expire(1)?, Some(last));
    assert!(client.expire(1)?.is_none());
    assert_eq!(client.callbacks.next_native(), Some(drain));
    for expected in [first, last] {
        let (key, frame) = queue(&mut client)?;
        assert_eq!(key, expected.key);
        assert!(
            matches!(ipc::Request::decode(frame.bytes())?, ipc::Request::Reply { id, decision: ipc::Decision::Drop } if id == key.id)
        );
        client.callbacks.written(key, frame.len(), true)?;
    }
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Admission order and opaque token identity must survive record movement"
)]
fn original_order_and_deadlines_survive_compaction_and_reused_ids() -> Result<(), Error> {
    let owner = Instance::new();
    let mut client = client(&owner, Limits::default())?;
    let now = Instant::now();
    let first = admit(&mut client, 2, 10, now + Duration::from_secs(60))?;
    let waiting = admit(&mut client, 3, 50, now + Duration::from_secs(50))?;
    let soon = now + Duration::from_secs(20);
    let earlier = admit(&mut client, 4, 40, soon)?;
    let later = admit(&mut client, 5, 30, now + Duration::from_secs(40))?;

    reply(&mut client, waiting.key, ipc::Decision::Forward)?;
    reply(&mut client, first.key, ipc::Decision::Forward)?;
    let (key, frame) = queue(&mut client)?;
    assert_eq!(key, first.key);
    client.callbacks.written(key, frame.len(), true)?;
    assert_eq!(client.callbacks.next_native(), Some(soon));

    let replacement = admit(&mut client, 2, 80, now + Duration::from_secs(70))?;
    assert!(matches!(
        client.reply(first, ipc::Decision::Forward),
        Err(Error::Protocol(Fault::Stale))
    ));
    // The newer callback is logically due first. Both are quarantined before
    // the next send, but Drop observations still follow admission order.
    assert_eq!(client.expire(45)?, Some(earlier));
    assert_eq!(client.expire(1)?, Some(later));
    reply(&mut client, replacement.key, ipc::Decision::Forward)?;

    for expected in [waiting, earlier, later, replacement] {
        let (key, frame) = queue(&mut client)?;
        assert_eq!(key, expected.key);
        client.callbacks.written(key, frame.len(), true)?;
    }
    assert_eq!(client.callbacks.next_native(), None);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The exact expired write must be retired before forming a replacement"
)]
fn an_expired_reply_can_only_be_replaced_before_its_first_write() -> Result<(), Error> {
    let owner = Instance::new();
    let mut client = client(&owner, Limits::default())?;
    let hard = Instant::now() + Duration::from_secs(60);
    let unwritten = admit(&mut client, 2, 10, hard)?;
    let exposed = admit(&mut client, 3, 20, hard)?;
    for request in [unwritten, exposed] {
        reply(&mut client, request.key, ipc::Decision::Answer(&[9]))?;
    }

    let (key, _) = queue(&mut client)?;
    assert_eq!(key, unwritten.key);
    let grace = client.limits.drain_grace;
    assert_eq!(
        client.callbacks.expire(10, grace, |retired| {
            assert_eq!(retired, key);
            Ok(())
        })?,
        Some(key)
    );
    let (key, frame) = queue(&mut client)?;
    assert!(
        matches!(ipc::Request::decode(frame.bytes())?, ipc::Request::Reply { id, decision: ipc::Decision::Drop } if id == unwritten.key.id)
    );
    client.callbacks.written(key, frame.len(), true)?;

    let (key, _) = queue(&mut client)?;
    assert_eq!(key, exposed.key);
    client.callbacks.written(key, 1, false)?;
    assert_eq!(
        client.callbacks.expire(20, grace, |retired| {
            assert_eq!(retired, key);
            Err(Fault::Deadline)
        }),
        Err(Fault::Deadline)
    );
    assert!(matches!(queue(&mut client), Err(Fault::NotReady)));
    Ok(())
}

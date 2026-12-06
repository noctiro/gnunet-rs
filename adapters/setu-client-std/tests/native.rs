//! SETU client ownership and result delivery over private Unix sockets.
#![cfg(unix)]
use gnunet_setu_client_host::{
    Client, Command, EndpointSource, Error as ClientError, Incoming, Instance, Limits, Reason,
    Step, Submission,
    clock::SystemClock,
    ipc::{self, Request, Response},
};
use std::{error::Error, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::Instant,
};
type Failure = Box<dyn Error + Send + Sync>;
const APP: [u8; 64] = [7; 64];
const PEER: [u8; 32] = [9; 32];
const ABI: ipc::Abi = ipc::Abi {
    order: ipc::Order::Little,
    align64: 8,
};
const CONTEXT: [u8; 4] = [0, 4, 0, 1];
const ELEMENT: [u8; 8192] = [0xa5; 8192];
const CURRENT_SIZE: u64 = 0x0102_0304_0506_0708;
const LARGE_CONTEXT: [u8; 8192] = {
    let mut context = [0x5a; 8192];
    let [high, low] = 8192_u16.to_be_bytes();
    context[0] = high;
    context[1] = low;
    context[2] = 0;
    context[3] = 1;
    context
};
async fn frame(stream: &mut UnixStream) -> Result<Vec<u8>, Failure> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let n = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if n < 4 {
        return Err("short actual frame".into());
    }
    let mut bytes = vec![0; n];
    bytes[..4].copy_from_slice(&header);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}
async fn response(stream: &mut UnixStream, value: Response<'_>) -> Result<(), Failure> {
    let mut bytes = vec![0; value.encoded_len(ABI)?];
    value.encode(ABI, &mut bytes)?;
    for part in bytes.chunks(3) {
        stream.write_all(part).await?;
    }
    Ok(())
}
async fn failure(stream: &mut UnixStream, request_id: u32) -> Result<(), Failure> {
    response(
        stream,
        Response::Result {
            current_size: 0,
            request: request_id,
            status: ipc::Status::Failure,
            element: ipc::Element { kind: 0, data: &[] },
        },
    )
    .await
}
async fn suggest(stream: &mut UnixStream, accept_id: u32, context: &[u8]) -> Result<(), Failure> {
    response(
        stream,
        Response::Incoming {
            incoming: accept_id,
            peer: PEER,
            context: Some(context),
        },
    )
    .await
}
fn operation_options() -> ipc::Options {
    ipc::Options {
        force_full: 1,
        symmetric: 1,
        upper_bound: 0x0102_0304_0506_0708,
        bandwidth_latency_tradeoff: 43,
        bucket_factor: 7,
        hashes: 5,
        ..ipc::Options::default()
    }
}
async fn actor(listener: UnixListener) -> Result<(), Failure> {
    let (mut set, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut set).await?, ABI)?,
        Request::Create
    );
    assert_eq!(
        Request::decode(&frame(&mut set).await?, ABI)?,
        Request::Add(ipc::Element {
            kind: 0x1234,
            data: b"opaque\0element"
        })
    );
    let first = match Request::decode(&frame(&mut set).await?, ABI)? {
        Request::Evaluate(ipc::Evaluate {
            request,
            peer: PEER,
            app: APP,
            options,
            context: Some(context),
        }) if context.as_bytes() == CONTEXT && options == operation_options() => request,
        _ => return Err("first original EVALUATE missing".into()),
    };
    failure(&mut set, first).await?;
    let second = match Request::decode(&frame(&mut set).await?, ABI)? {
        Request::Evaluate(evaluate) => evaluate.request,
        _ => return Err("second original EVALUATE missing".into()),
    };
    assert_ne!(first, second);
    assert_eq!(
        Request::decode(&frame(&mut set).await?, ABI)?,
        Request::Cancel { request: second }
    );
    // A late original failure is allowed to arrive after local CANCEL submission.
    failure(&mut set, second).await?;
    let (mut monitor, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut monitor).await?, ABI)?,
        Request::Listen {
            reserved: 0,
            app: APP
        }
    );
    suggest(&mut monitor, 7, &LARGE_CONTEXT).await?;
    suggest(&mut monitor, 8, &LARGE_CONTEXT).await?;
    assert_eq!(
        Request::decode(&frame(&mut monitor).await?, ABI)?,
        Request::Reject { incoming: 7 }
    );
    let third = match Request::decode(&frame(&mut set).await?, ABI)? {
        Request::Accept {
            incoming: 8,
            request,
            options,
        } if options == ipc::Options::default() => request,
        _ => return Err("original ACCEPT missing".into()),
    };
    assert_ne!(third, first);
    assert_ne!(third, second);
    failure(&mut set, third).await?;
    suggest(&mut monitor, 9, &CONTEXT).await?;
    drop(monitor);
    let (mut replacement, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?, ABI)?,
        Request::Listen {
            reserved: 0,
            app: APP
        }
    );
    suggest(&mut replacement, 9, &CONTEXT).await?; // same raw id; distinct actual MQ epoch
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?, ABI)?,
        Request::Reject { incoming: 9 }
    );
    suggest(&mut replacement, 10, &CONTEXT).await?;
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?, ABI)?,
        Request::Reject { incoming: 10 }
    );
    drop(set); // original set source loss; the client must not recreate it
    let mut byte = [0; 1];
    assert_eq!(replacement.read(&mut byte).await?, 0);
    Ok(())
}
async fn written(client: &mut Client<'_>, command: Command, until: Instant) -> Result<(), Failure> {
    loop {
        match client.drive(Some(until)).await? {
            Step::Written(_, _, actual) if actual == command => return Ok(()),
            Step::WaitDeadline | Step::Closed | Step::Lost(..) => {
                return Err("original write did not finish".into());
            }
            _ => {}
        }
    }
}
async fn incoming<'id>(client: &mut Client<'id>, until: Instant) -> Result<Incoming<'id>, Failure> {
    loop {
        match client.drive(Some(until)).await? {
            Step::Incoming(input) => return Ok(input),
            Step::WaitDeadline | Step::Closed | Step::Lost(..) => {
                return Err("original incoming request missing".into());
            }
            _ => {}
        }
    }
}

async fn checked_result_frames(
    listener: UnixListener,
    abi: ipc::Abi,
) -> Result<(u32, [Vec<u8>; 2]), Failure> {
    let (mut set, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut set).await?, abi)?,
        Request::Create
    );
    let evaluate = frame(&mut set).await?;
    let Request::Evaluate(evaluate) = Request::decode(&evaluate, abi)? else {
        return Err("original EVALUATE missing".into());
    };
    let request = evaluate.request;
    let mut frames = [Vec::new(), Vec::new()];
    for (bytes, (status, kind, data)) in frames.iter_mut().zip([
        (ipc::Status::AddLocal, 0x1234, ELEMENT.as_slice()),
        (
            ipc::Status::Done,
            0x4321,
            b"unused terminal bytes".as_slice(),
        ),
    ]) {
        let value = Response::Result {
            current_size: CURRENT_SIZE,
            request,
            status,
            element: ipc::Element { kind, data },
        };
        bytes.resize(value.encoded_len(abi)?, 0);
        value.encode(abi, bytes)?;
        set.write_all(bytes).await?;
    }
    Ok((request, frames))
}

#[test]
fn result_borrows_the_original_payload_under_each_alignment() -> Result<(), Failure> {
    let directory = gnunet_test_fixtures::private_directory()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for align64 in [4, 8] {
                let abi = ipc::Abi { align64, ..ABI };
                let socket = directory.path().join(format!("setu-{align64}.sock"));
                let actor = tokio::spawn(checked_result_frames(UnixListener::bind(&socket)?, abi));
                let source = EndpointSource::unix_with_clock(socket, Arc::new(SystemClock));
                let until = source
                    .clock()
                    .sample()?
                    .now
                    .as_micros()
                    .checked_add(5_000_000)
                    .ok_or("deadline overflow")?;
                let end = Instant::now() + Duration::from_secs(4);
                let instance = Instance::new();
                let mut client = Client::new_set(
                    &instance,
                    source,
                    Limits {
                        abi,
                        ..Limits::default()
                    },
                    until,
                )?;
                written(&mut client, Command::Create, end).await?;
                let operation = client.evaluate(PEER, APP, ipc::Options::default(), None, until)?;
                let mut results = Vec::new();
                while results.len() < 2 {
                    match client.drive(Some(end)).await? {
                        Step::Result(record) => results.push(record),
                        Step::WaitDeadline | Step::Closed | Step::Lost(..) => {
                            return Err("original result missing".into());
                        }
                        _ => {}
                    }
                }
                let (request, frames) = tokio::time::timeout_at(end, actor).await???;
                let [added, done] = results.as_slice() else {
                    return Err("expected one element and one terminal result".into());
                };
                for (result, frame) in results.iter().zip(frames) {
                    assert_eq!(result.operation(), operation);
                    assert_eq!(result.request_id(), request);
                    assert_eq!(result.current_size(), CURRENT_SIZE);
                    assert_eq!(result.bytes(), frame);
                }
                assert_eq!(added.status(), ipc::Status::AddLocal);
                let element = added.element().ok_or("original element missing")?;
                let tail = &added.bytes()[abi.result_len()..];
                assert_eq!(element.kind, 0x1234);
                assert_eq!(element.data, &ELEMENT);
                assert_eq!(element.data.as_ptr(), tail.as_ptr());
                assert_eq!(done.status(), ipc::Status::Done);
                assert!(done.element().is_none());
            }
            Ok(())
        })
}

#[test]
fn original_set_cancel_listener_lease_and_reconnect_are_distinct() -> Result<(), Failure> {
    let directory = gnunet_test_fixtures::private_directory()?;
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(8), async {
            let socket = directory.path().join("setu.sock");
            let actor = tokio::spawn(actor(UnixListener::bind(&socket)?));
            let clock = Arc::new(SystemClock);
            let source = || EndpointSource::unix_with_clock(socket.clone(), clock.clone());
            let until = source().clock().sample()?.now.as_micros().checked_add(10_000_000).ok_or("deadline overflow")?;
            let end = Instant::now() + Duration::from_secs(6);
            let incoming_bytes = Response::Incoming {incoming:7, peer:PEER, context:Some(&LARGE_CONTEXT)}
                .encoded_len(ABI)?;
            let limits = Limits { operations:2, incoming:2, incoming_lifetime_micros:2_000_000, abi:ABI,
                incoming_bytes, io_slice_bytes:3, ..Limits::default() };
            let set_instance = Instance::new();
            let listener_instance = Instance::new();
            let mut set = Client::new_set(&set_instance, source(), limits, until)?;
            written(&mut set, Command::Create, end).await?;
            assert!(set.initialized());
            set.add(0x1234, b"opaque\0element", until)?;
            written(&mut set, Command::Add, end).await?;
            assert!(matches!(
                set.evaluate(PEER, APP, operation_options(), Some(&CONTEXT[..3]), until),
                Err(ClientError::Protocol(gnunet_types::Error::Truncated))
            ));
            let first = set.evaluate(PEER, APP, operation_options(), Some(&CONTEXT), until)?;
            loop {
                match set.drive(Some(end)).await? {
                    Step::Result(result) => {
                        assert_eq!(result.operation(), first);
                        assert_eq!(result.bytes().len(), ABI.result_len());
                        assert_eq!(result.status(), ipc::Status::Failure);
                        assert!(result.element().is_none());
                        break;
                    }
                    Step::WaitDeadline | Step::Lost(..) => return Err("actual failure reply missing".into()),
                    _ => {}
                }
            }
            let second = set.evaluate(PEER, APP, ipc::Options::default(), None, until)?;
            written(&mut set, Command::Evaluate, end).await?;
            set.cancel(second)?;
            written(&mut set, Command::Cancel, end).await?;
            assert!(matches!(set.next_event(),Some(Step::LocalEnd(operation,Reason::Cancelled,Submission::CancelSubmitted)) if operation==second));
            let unsent = set.evaluate(PEER, APP, ipc::Options::default(), None, until)?;
            set.cancel(unsent)?;
            assert!(matches!(set.next_event(),Some(Step::LocalEnd(operation,Reason::Cancelled,Submission::Unsent)) if operation==unsent));
            let mut listener = Client::new_listener(&listener_instance, source(), limits, APP, until)?;
            written(&mut listener, Command::Listen, end).await?;
            let abandoned = incoming(&mut listener, end).await?;
            assert!(abandoned.pending());
            loop {
                match listener.drive(Some(end)).await? {
                    Step::Capacity => break,
                    Step::Incoming(_) | Step::WaitDeadline | Step::Lost(..) => {
                        return Err("the second suggestion did not remain behind the byte bound".into());
                    }
                    _ => {}
                }
            }
            drop(abandoned);
            let mut accepted = None;
            let mut rejected = false;
            while accepted.is_none() || !rejected {
                match listener.drive(Some(end)).await? {
                    Step::Incoming(original) if accepted.is_none() => accepted = Some(original),
                    Step::Written(_, _, Command::Reject) => rejected = true,
                    Step::Incoming(_) | Step::WaitDeadline | Step::Lost(..) => {
                        return Err("the original REJECT and retained suggestion did not both arrive".into());
                    }
                    _ => {}
                }
            }
            let mut accepted = accepted.ok_or("retained suggestion missing")?;
            assert_eq!(accepted.accept_id(), 8);
            assert_eq!(accepted.peer(), PEER);
            let context = accepted.context().ok_or("original context missing")?;
            let tail = &accepted.bytes()[ipc::INCOMING_PREFIX..];
            assert_eq!(context, &LARGE_CONTEXT);
            assert_eq!(context.as_ptr(), tail.as_ptr());
            let third = set.accept(&mut accepted, ipc::Options::default(), until)?;
            assert!(!accepted.pending()); drop(accepted);
            loop {
                match set.drive(Some(end)).await? {
                    Step::Result(result) => {
                        assert_eq!(result.operation(), third);
                        assert_eq!(result.status(), ipc::Status::Failure);
                        break;
                    }
                    Step::WaitDeadline | Step::Lost(..) => return Err("accepted operation reply missing".into()),
                    _ => {}
                }
            }
            let mut old = incoming(&mut listener, end).await?;
            let old_epoch = old.epoch().diagnostic();
            loop {
                match listener.drive(Some(end)).await? {
                    Step::Lost(..) => break,
                    Step::WaitDeadline => return Err("actual listener loss missing".into()),
                    _ => {}
                }
            }
            assert!(!old.pending());
            assert!(set.accept(&mut old, ipc::Options::default(), until).is_err());
            listener.reconnect_listener()?;
            let replacement = incoming(&mut listener, end).await?;
            assert_ne!(old_epoch, replacement.epoch().diagnostic());
            assert!(replacement.pending()); assert!(!old.pending());
            drop(replacement);
            written(&mut listener, Command::Reject, end).await?;
            let mut expired = incoming(&mut listener, end).await?;
            assert!(expired.pending());
            written(&mut listener, Command::Reject, end).await?;
            assert!(!expired.pending());
            assert!(set.accept(&mut expired, ipc::Options::default(), until).is_err());
            loop {
                match set.drive(Some(end)).await? {
                    Step::Lost(..) => break,
                    Step::WaitDeadline | Step::Closed => return Err("actual set source loss missing".into()),
                    _ => {}
                }
            }
            assert!(!set.initialized());
            assert!(set.reconnect_listener().is_err());
            assert!(set.add(1, b"after-loss", until).is_err());
            let _closed_listener = listener.close();
            let _closed_set = set.close();
            tokio::time::timeout(Duration::from_secs(2), actor).await???;
            drop((old, expired, listener, set));
            Ok::<(), Failure>(())
        }).await??;
        Ok::<(), Failure>(())
    })
}

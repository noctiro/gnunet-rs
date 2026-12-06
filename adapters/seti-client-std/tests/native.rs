//! SETI client ownership over local IPC with a scripted service counterpart.
#![cfg(unix)]
use gnunet_seti_client_host::{
    Client, Command, ElementTypeOrder, EndpointSource, Incoming, Instance, Limits, Reason, Step,
    Submission,
    clock::{ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    ipc::{self, Request, Response},
};
use std::{error::Error, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::Instant,
};
type Failure = Box<dyn Error + Send + Sync>;
const APP: [u8; 64] = [7; 64];
const PEER: [u8; 32] = [9; 32];
const CONTEXT: [u8; 4] = [0, 4, 0, 1];
const RESULT_DATA: [u8; 64] = [0xa5; 64];
const LARGE_CONTEXT: [u8; 8192] = {
    let mut context = [0x5a; 8192];
    let [high, low] = 8192_u16.to_be_bytes();
    context[0] = high;
    context[1] = low;
    context[2] = 0;
    context[3] = 1;
    context
};
struct AheadClock;
impl RuntimeClock for AheadClock {
    fn sample(&self) -> Result<ClockSample, gnunet_types::Error> {
        let mut sample = SystemClock.sample()?;
        sample.now = gnunet_types::AbsoluteTime::from_micros(
            sample
                .now
                .as_micros()
                .checked_add(60_000_000)
                .ok_or(gnunet_types::Error::Overflow)?,
        );
        Ok(sample)
    }
    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, gnunet_types::Error> {
        SystemClock.subscribe()
    }
}

struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, Failure> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let path = std::env::temp_dir().join(format!("gseti-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}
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
    let layout = ipc::ResultLayout::Aligned24;
    let mut bytes = vec![0; value.encoded_len_with_layout(layout)?];
    value.encode_with_layout(&mut bytes, layout)?;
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
            request_id,
            status: ipc::FAILURE,
            element_type: 0,
            data: &[],
        },
    )
    .await
}
async fn suggest(stream: &mut UnixStream, accept_id: u32, context: &[u8]) -> Result<(), Failure> {
    response(
        stream,
        Response::Request {
            accept_id,
            peer: PEER,
            context: Some(context),
        },
    )
    .await
}
async fn actor(listener: UnixListener) -> Result<(), Failure> {
    let (mut set, _) = listener.accept().await?;
    assert_eq!(Request::decode(&frame(&mut set).await?)?, Request::Create);
    assert_eq!(
        Request::decode(&frame(&mut set).await?)?,
        Request::Add {
            element_type: 0x1234,
            reserved: 0,
            data: b"opaque\0element"
        }
    );
    let first = match Request::decode(&frame(&mut set).await?)? {
        Request::Evaluate {
            request_id,
            peer: PEER,
            app_id: APP,
            return_intersection: 1,
            context: Some(context),
        } if context == CONTEXT => request_id,
        _ => return Err("first original EVALUATE missing".into()),
    };
    response(
        &mut set,
        Response::Result {
            current_size: 0,
            request_id: first + 1,
            status: u16::MAX,
            element_type: 0,
            data: &[],
        },
    )
    .await?;
    response(
        &mut set,
        Response::Result {
            current_size: 9,
            request_id: first,
            status: ipc::DEL_LOCAL,
            element_type: 0x3412,
            data: &RESULT_DATA,
        },
    )
    .await?;
    response(
        &mut set,
        Response::Result {
            current_size: 0,
            request_id: first,
            status: ipc::FAILURE,
            element_type: 0xeeee,
            data: b"ignored",
        },
    )
    .await?;
    let second = match Request::decode(&frame(&mut set).await?)? {
        Request::Evaluate { request_id, .. } => request_id,
        _ => return Err("second original EVALUATE missing".into()),
    };
    assert_ne!(first, second);
    assert_eq!(
        Request::decode(&frame(&mut set).await?)?,
        Request::Cancel { request_id: second }
    );
    let (mut monitor, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut monitor).await?)?,
        Request::Listen {
            operation: 0,
            app_id: APP
        }
    );
    suggest(&mut monitor, 7, &LARGE_CONTEXT).await?;
    suggest(&mut monitor, 8, &LARGE_CONTEXT).await?;
    assert_eq!(
        Request::decode(&frame(&mut monitor).await?)?,
        Request::Reject { accept_id: 7 }
    );
    let third = match Request::decode(&frame(&mut set).await?)? {
        Request::Accept {
            accept_id: 8,
            request_id,
            return_intersection: 0,
        } => request_id,
        _ => return Err("original ACCEPT missing".into()),
    };
    assert_ne!(third, first);
    assert_ne!(third, second);
    failure(&mut set, third).await?;
    suggest(&mut monitor, 9, &CONTEXT).await?;
    drop(monitor);
    let (mut replacement, _) = listener.accept().await?;
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?)?,
        Request::Listen {
            operation: 0,
            app_id: APP
        }
    );
    suggest(&mut replacement, 9, &CONTEXT).await?; // same raw id; distinct actual MQ epoch
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?)?,
        Request::Reject { accept_id: 9 }
    );
    suggest(&mut replacement, 10, &CONTEXT).await?;
    assert_eq!(
        Request::decode(&frame(&mut replacement).await?)?,
        Request::Reject { accept_id: 10 }
    );
    let mut byte = [0; 1];
    assert_eq!(replacement.read(&mut byte).await?, 0);
    assert_eq!(set.read(&mut byte).await?, 0); // no ACCEPT was sent for stale input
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
#[test]
fn original_set_cancel_listener_lease_and_reconnect_are_distinct() -> Result<(), Failure> {
    let directory = Directory::new()?;
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        tokio::time::timeout(Duration::from_secs(8), async {
            let socket = directory.0.join("seti.sock");
            let actor = tokio::spawn(actor(UnixListener::bind(&socket)?));
            let clock = Arc::new(SystemClock);
            let source = || EndpointSource::unix_with_clock(socket.clone(), clock.clone());
            let until = source().clock().sample()?.now.as_micros().checked_add(10_000_000).ok_or("deadline overflow")?;
            let end = Instant::now() + Duration::from_secs(6);
            let incoming_bytes = Response::Request {accept_id:7, peer:PEER, context:Some(&LARGE_CONTEXT)}
                .encoded_len_with_layout(ipc::ResultLayout::Aligned24)?;
            let limits = Limits { operations:2, incoming:2, incoming_lifetime_micros:2_000_000, result_layout:ipc::ResultLayout::Aligned24,
                element_type_order:ElementTypeOrder::CNativeLittle,
                incoming_bytes, io_slice_bytes:3, ..Limits::default() };
            let mut set_instance = Instance::new();
            let mut listener_instance = Instance::new();
            let set_source = EndpointSource::unix_with_clock(socket.clone(), Arc::new(AheadClock));
            let set_until = set_source.clock().sample()?.now.as_micros().checked_add(10_000_000).ok_or("set deadline overflow")?;
            let mut set = Client::new_set(&mut set_instance, set_source, limits, set_until)?;
            written(&mut set, Command::Create, end).await?;
            assert!(set.initialized());
            set.add(0x1234, b"opaque\0element", set_until)?;
            written(&mut set, Command::Add, end).await?;
            let first = set.evaluate(PEER, APP, true, Some(&CONTEXT), set_until)?;
            let mut first_request = None;
            loop {
                match set.drive(Some(end)).await? {
                    Step::Result(result) => {
                        assert_eq!(result.operation(), first);
                        match result.status() {
                            ipc::Status::DelLocal => {
                                assert!(first_request.replace(result.request_id()).is_none());
                                assert_eq!(result.current_size(), 9);
                                assert_eq!(result.raw_element_type(), 0x3412);
                                let element = result.element().ok_or("missing DEL_LOCAL element")?;
                                assert_eq!(element.element_type, 0x1234);
                                assert_eq!(element.data, RESULT_DATA);
                                assert!(std::ptr::eq(element.data,
                                    &result.bytes()[ipc::ResultLayout::Aligned24.prefix()..]));
                            }
                            ipc::Status::Failure => {
                                assert_eq!(first_request, Some(result.request_id()));
                                assert_eq!(result.raw_element_type(), 0xeeee);
                                assert_eq!(result.payload(), b"ignored");
                                assert!(result.element().is_none());
                                break;
                            }
                            _ => return Err("unexpected original result".into()),
                        }
                    }
                    Step::WaitDeadline | Step::Lost(..) => return Err("actual failure reply missing".into()),
                    _ => {}
                }
            }
            let second = set.evaluate(PEER, APP, false, None, set_until)?;
            written(&mut set, Command::Evaluate, end).await?;
            set.cancel(second)?;
            written(&mut set, Command::Cancel, end).await?;
            assert!(matches!(set.next_event(),Some(Step::LocalEnd(operation,Reason::Cancelled,Submission::CancelSubmitted)) if operation==second));
            let mut listener = Client::new_listener(&mut listener_instance, source(), limits, APP, until)?;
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
            let context = accepted.context().ok_or("missing original context")?;
            assert_eq!(context, LARGE_CONTEXT);
            assert!(std::ptr::eq(context, &accepted.bytes()[accepted.bytes().len() - context.len()..]));
            let third = set.accept(&mut accepted, false, set_until)?;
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
            assert!(set.accept(&mut old, false, set_until).is_err());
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
            assert!(set.accept(&mut expired, false, set_until).is_err());
            let closing = set.evaluate(PEER, APP, false, None, set_until)?;
            let cancelled = set.evaluate(PEER, APP, false, None, set_until)?;
            set.cancel(cancelled)?;
            assert!(matches!(
                set.evaluate(PEER, APP, false, None, set_until),
                Err(gnunet_seti_client_host::Error::Protocol(gnunet_types::Error::WouldBlock))
            ));
            let _closed_listener = listener.close();
            let _closed_set = set.close();
            assert!(matches!(set.next_event(),
                Some(Step::LocalEnd(op, Reason::Cancelled, Submission::Unsent)) if op == cancelled));
            assert!(matches!(set.next_event(),
                Some(Step::LocalEnd(op, Reason::Closed, Submission::Unsent)) if op == closing));
            assert!(set.next_event().is_none());
            tokio::time::timeout(Duration::from_secs(2), actor).await???;
            drop((old, expired, listener, set));
            Ok::<(), Failure>(())
        }).await??;
        Ok::<(), Failure>(())
    })
}

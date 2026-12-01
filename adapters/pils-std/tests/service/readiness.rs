use super::{Failure, Scratch, frame, send};
use gnunet_config::Configuration;
use gnunet_pils_host::{
    service::{ClientId, CloseCause, Handled, Host, Limits, Progress},
    startup,
};
use gnunet_service_runtime::{clock::SystemClock, service::Listener};
use gnunet_wire::official::{
    message_type as mt,
    pils::{PeerUpdate, Request},
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

fn prepared(scratch: &Scratch, limits: Limits) -> Result<Host, Failure> {
    let mut config = Configuration::default();
    let key = scratch.0.join("readiness.key");
    config.set_value(
        b"PEER",
        b"PRIVATE_KEY",
        Some(&gnunet_native::os_bytes::encode(key.as_os_str())),
    )?;
    Ok(startup::prepare(&config, Arc::new(SystemClock), limits)?.into_host())
}

async fn subscribe(
    host: &mut Host,
    tcp: &TcpListener,
    deadline: Instant,
) -> Result<(ClientId, TcpStream, Zeroizing<Vec<u8>>), Failure> {
    let mut stream = TcpStream::connect(tcp.local_addr()?).await?;
    let listeners = [Listener::Tcp(tcp)];
    let mut observe = |_| {};
    let event = host.drive(&listeners, &mut observe, Some(deadline)).await?;
    let Progress::Admitted { id, .. } = event else {
        return Err(format!("expected admission, got {event:?}").into());
    };
    loop {
        match host.drive(&listeners, &mut observe, Some(deadline)).await? {
            Progress::Written {
                id: source,
                complete,
                ..
            } if id == source => {
                if complete {
                    break;
                }
            }
            event => return Err(format!("expected initial HELLO write, got {event:?}").into()),
        }
    }
    let hello = timeout_at(deadline, frame(&mut stream)).await??;
    Ok((id, stream, hello))
}

async fn close_idle(host: &mut Host, stream: TcpStream, id: ClientId) -> Result<(), Failure> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observe = |_| {};
    let mut drive = pin!(host.drive(&[], &mut observe, Some(deadline)));
    let mut stream = Some(stream);
    let event = poll_fn(|cx| {
        if let Some(stream) = stream.take() {
            // Let the cooperative yield pass, then park on idle native streams
            // before the peer closes and the reactor delivers readable EOF.
            assert!(drive.as_mut().poll(cx).is_pending());
            assert!(drive.as_mut().poll(cx).is_pending());
            drop(stream);
            return Poll::Pending;
        }
        drive.as_mut().poll(cx)
    })
    .await?;
    assert!(
        matches!(event, Progress::ClientClosed { id: closed, cause: CloseCause::Eof, .. } if closed == id),
        "wanted clean EOF from {id:?}, got {event:?}"
    );
    Ok(())
}

#[test]
fn retired_idle_slot_can_wake_for_its_new_stream() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let mut host = prepared(
        &scratch,
        Limits {
            clients: 3,
            ..Limits::default()
        },
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (first, _first, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (retired, old, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (last, _last, _) = subscribe(&mut host, &tcp, deadline).await?;
            close_idle(&mut host, old, retired).await?;
            let (replacement, new, _) = subscribe(&mut host, &tcp, deadline).await?;
            assert_ne!(retired, replacement);
            close_idle(&mut host, new, replacement).await?;
            assert_eq!(host.clients(), 2);
            host.close();
            let mut closed = Vec::new();
            while let Some(event) = host.next_event() {
                match event {
                    Progress::ClientClosed {
                        id,
                        cause: CloseCause::Shutdown,
                        ..
                    } => closed.push(id.value()),
                    event => return Err(format!("unexpected shutdown event {event:?}").into()),
                }
            }
            closed.sort_unstable();
            assert_eq!(closed, [first.value(), last.value()]);
            assert_eq!(host.report().closed, 4);
            Ok(())
        })
}

#[test]
fn over_budget_broadcast_reports_every_retirement_and_the_request() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let mut limits = Limits {
        clients: 3,
        ..Limits::default()
    };
    limits.output.bytes = 512;
    let mut host = prepared(&scratch, limits)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (source, mut sender, hello) = subscribe(&mut host, &tcp, deadline).await?;
            let (second, _second, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (third, _third, _) = subscribe(&mut host, &tcp, deadline).await?;
            let mut block = PeerUpdate::decode(&hello)?.block.to_vec();
            for port in 2000..2032 {
                block.extend_from_slice(format!("gnunet+tcp://127.0.0.1:{port}\0").as_bytes());
            }
            timeout_at(deadline, send(&mut sender, Request::Feed { block: &block })).await??;
            let mut observe = |_| {};
            let first_event = loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } if id == source => {}
                    event => break event,
                }
            };
            assert_eq!(host.clients(), 0);
            host.close();
            let mut closed = Vec::new();
            let mut request = false;
            for event in
                std::iter::once(first_event).chain(std::iter::from_fn(|| host.next_event()))
            {
                match event {
                    Progress::ClientClosed {
                        id,
                        cause: CloseCause::Output { .. },
                        ..
                    } => closed.push(id.value()),
                    Progress::Request {
                        id,
                        message: mt::PILS_FEED_ADDRESSES,
                        handled: Handled::Broadcast { .. },
                    } if id == source && !request => request = true,
                    event => return Err(format!("unexpected fanout event {event:?}").into()),
                }
            }
            closed.sort_unstable();
            assert_eq!(closed, [source.value(), second.value(), third.value()]);
            assert!(request);
            Ok(())
        })
}

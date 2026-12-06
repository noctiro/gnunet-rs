//! Native TLS drivers, private IPC and signed Rust PILS component fixtures.
//! This does not qualify official C peers or GNUnet identity authentication.
use super::*;
use crate::endpoint::Endpoints;
use gnunet_pils::{HelloLimits, MasterKey, Service};
use gnunet_service_runtime::{
    clock::SystemClock,
    local::{Listener, Stream},
};
use std::{
    io,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    task::Waker,
};

type Failure = Box<dyn std::error::Error>;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}
fn drain(stream: &Stream, bytes: &mut Vec<u8>) -> io::Result<bool> {
    let mut buffer = [0; 4096];
    loop {
        match stream.try_read(&mut buffer) {
            Ok(0) => return Ok(true),
            Ok(n) => bytes.extend_from_slice(&buffer[..n]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(error) => return Err(error),
        }
    }
}
async fn case(profile: crate::Profile, changed_peer: bool) -> Result<(), Failure> {
    let temporary = std::env::temp_dir();
    let name = format!(
        "quic-source-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    gnunet_native::filesystem::Directory::open(&temporary)?
        .create_private_directory(std::ffi::OsStr::new(&name))?;
    let directory = Directory(temporary.join(name));
    let p = directory.0.join("p");
    let t = directory.0.join("t");
    let p_listener = Listener::bind(&p)?;
    let t_listener = Listener::bind(&t)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let utc = clock.sample()?.now.as_micros();
    let hello = HelloLimits {
        maximum_input_bytes: 2048,
        maximum_address_bytes: 1024,
        maximum_addresses: 8,
    };
    let original = Service::<2048>::new(
        MasterKey::from_seed([7; 32]),
        gnunet_pils::Profile::Reference029,
        utc,
        hello,
    )?;
    let replacement = Service::<2048>::new(
        MasterKey::from_seed([if changed_peer { 8 } else { 7 }; 32]),
        gnunet_pils::Profile::Reference029,
        utc,
        hello,
    )?;
    let original_peer = *original.identity().public_key().as_bytes();
    let limits = Limits {
        backend: endpoint::Limits {
            connections: 2,
            bidi: 4,
            ..Default::default()
        },
        h3_polls: 1,
        io_slice: 7,
        startup: Duration::from_secs(5),
        lifetime: Duration::from_secs(15),
        close_grace: Duration::from_millis(100),
        ..Default::default()
    };
    let instance = Instance::new();
    let count = limits.backend.connections;
    let mut raw_bodies = vec![vec![0; limits.raw_body]; count];
    let mut raw_loans: Vec<_> = raw_bodies
        .iter_mut()
        .map(|body| Some(gnunet_transport_quic::frame::Slot::borrowed(body)))
        .collect();
    let reservation =
        gnunet_transport_quic::h3::SlotReservation::new(limits.h3_polls + 2, limits.h3_body)?;
    let mut h3_loans: Vec<_> = (0..count)
        .map(|_| Some(gnunet_transport_quic::h3::SlotLoan::Deferred(reservation)))
        .collect();
    let loans = match profile {
        crate::Profile::Raw => Buffers::Raw(&mut raw_loans),
        crate::Profile::Http3 => Buffers::Http3(&mut h3_loans),
    };
    let mut pils_instance = gnunet_pils::client::Instance::new();
    let mut runtime = Runtime::new(
        &instance,
        &mut pils_instance,
        Sources {
            transport: EndpointSource::unix_with_clock(t, clock.clone()),
            pils: EndpointSource::unix_with_clock(p, clock),
            nat: None,
        },
        "127.0.0.1:0".parse::<SocketAddr>()?.try_into()?,
        Tls::fresh(profile, vec!["gnunet".into()])?,
        loans,
        limits,
    )?;
    let bound = runtime.local_addr()?;
    let allocation = runtime.epoch;
    let mut peer = Endpoints::bind(
        Bindings::try_from(SocketAddr::new(bound.ip(), 0))?.into(),
        Tls::fresh(profile, vec!["gnunet".into()])?,
        limits.backend,
        Instant::now() + Duration::from_secs(15),
        &Default::default(),
    )
    .map_err(Fault::from)?;
    let mut connecting: Vec<quinn::Connecting> = Vec::new();
    let mut connections = Vec::new();
    let mut streams: Vec<(Stream, Vec<u8>, bool)> = Vec::new();
    let mut source = None;
    let mut accepted = 0;
    let mut write = 0;
    let mut cut = false;
    let mut losses = 0;
    let mut old_exposed = 0;
    let mut first_bound = None;
    let mut saw_unsigned = false;
    let mut cx = Context::from_waker(Waker::noop());
    let until = Instant::now() + Duration::from_secs(10);
    let exercise_callbacks = matches!(profile, crate::Profile::Raw) && !changed_peer;
    let remote_profile = gnunet_transport_quic::Instance::new();
    let remote_peer = [13; 32];
    let mut remote_body = vec![0; limits.raw_body];
    let mut remote_loan = Some(gnunet_transport_quic::frame::Slot::borrowed(
        &mut remote_body,
    ));
    let mut remote_link = None;
    let mut submitted = 0_u64;
    let mut retired_queue = None;
    let mut first_flow = None;
    let mut released_first = false;
    let mut held_flow = None;
    loop {
        peer.poll_drivers(&mut cx).map_err(Fault::from)?;
        let mut position = 0;
        while let Some(attempt) = connecting.get_mut(position) {
            if let Poll::Ready(result) = Pin::new(attempt).poll(&mut cx) {
                connections.push(result?);
                drop(connecting.swap_remove(position));
            } else {
                position += 1;
            }
        }
        if exercise_callbacks && !cut {
            let now = runtime.mono()?;
            if remote_link.is_none()
                && let Some(connection) = connections.first()
            {
                remote_link = Some(
                    raw::Link::adopt(
                        connection,
                        &remote_profile,
                        now,
                        &mut remote_loan,
                        gnunet_transport_quic::raw::Options {
                            local: remote_peer,
                            role: Role::Initiator {
                                expected: original_peer,
                            },
                            until: MonoInstant(micros(until - runtime.native_epoch)?),
                            max_frame: limits.raw_body,
                        },
                    )
                    .map_err(Fault::from)?,
                );
            }
            if let Some(link) = &mut remote_link {
                if let application::Step::ProviderAccepted {
                    id, complete: true, ..
                } = link.poll(&mut cx, now).map_err(Fault::from)?
                {
                    link.take_accepted(id).map_err(Fault::from)?;
                }
                if (submitted == 0 || submitted == 1 && released_first)
                    && link.may_send(now).map_err(Fault::from)?
                {
                    submitted += 1;
                    link.queue(
                        SendId(submitted),
                        ipc::SendBody::copy_from(&[0, 4, 0, 0])?,
                        until,
                        now,
                    )
                    .map_err(Fault::from)?;
                }
            }
        }
        if let Poll::Ready(result) = runtime.poll(&mut cx, None, &mut |event| match event {
            Event::IdentityEnded { .. } => losses += 1,
            Event::TransportOutputRetired {
                generation: 1,
                bytes,
                ..
            } => old_exposed += bytes,
            Event::QueueWritten { queue, .. } if exercise_callbacks => retired_queue = Some(queue),
            Event::IncomingWritten { flow_id, .. } if exercise_callbacks => {
                if first_flow.is_none() {
                    first_flow = Some(flow_id);
                } else {
                    held_flow = Some(flow_id);
                }
            }
            _ => {}
        }) {
            result?;
        }
        if let Some(flow) = first_flow
            && !released_first
        {
            if !matches!(
                runtime.acknowledge_incoming(flow, [0; 32]),
                Err(Fault::Protocol(Protocol::Conflict))
            ) {
                return Err("a callback for the wrong peer reached a native frame".into());
            }
            runtime.acknowledge_incoming(flow, remote_peer)?;
            if !matches!(
                runtime.rows.mark_incoming_written(flow),
                Err(Protocol::Stale)
            ) {
                return Err("a consumed callback remained routable".into());
            }
            released_first = true;
        }
        if cut && runtime.pils.epoch().is_some() {
            assert!(
                runtime.rows.is_empty() && runtime.links.available(),
                "successor PILS source polled before old driver/loans retired"
            );
        }
        if let Poll::Ready(result) = t_listener.poll_accept(&mut cx) {
            streams.push((result?.0, Vec::new(), false));
        }
        for (stream, bytes, ended) in &mut streams {
            if !*ended {
                *ended = drain(stream, bytes)?;
            }
        }
        if let Poll::Ready(result) = p_listener.poll_accept(&mut cx) {
            accepted += 1;
            write = 0;
            if accepted == 2 {
                drop(result?.0);
                saw_unsigned = true;
            } else {
                source = Some(result?.0);
            }
        }
        if let Some(stream) = &source {
            let announcement = if accepted == 1 {
                original.announcement()
            } else {
                replacement.announcement()
            };
            if write < announcement.len() {
                match stream.try_write(&announcement[write..]) {
                    Ok(0) => return Err("fixture PILS write zero".into()),
                    Ok(n) => write += n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        if runtime.restored && !cut && connecting.is_empty() && connections.is_empty() {
            for _ in 0..count {
                connecting.push(
                    peer.dial(bound, |_| Ok(()))
                        .map_err(Fault::from)?
                        .connecting,
                );
            }
        }
        if !cut
            && connections.len() == count
            && runtime.rows.len() == count
            && runtime.rows.values().all(|row| row.link().is_some())
            && (!exercise_callbacks || held_flow.is_some())
        {
            assert_eq!(runtime.identity.selected(), Some(original_peer));
            if exercise_callbacks {
                let queue = retired_queue.ok_or("frame had no registered queue")?;
                if first_flow == held_flow
                    || runtime
                        .rows
                        .queue_mut(queue)
                        .and_then(|change| change.row.peer())
                        != Some(remote_peer)
                {
                    return Err("the second frame did not retain its own callback and queue".into());
                }
            }
            drop(source.take());
            cut = true;
        }
        if cut && runtime.identity.source_lost() {
            let current = runtime
                .identity
                .bound()
                .ok_or("source loss omitted recovery bound")?;
            if let Some(first) = first_bound {
                assert_eq!(
                    current, first,
                    "connection retry renewed original recovery bound"
                );
            } else {
                first_bound = Some(current);
            }
            assert!(runtime.identity.selected().is_none());
        }
        if cut && accepted >= 3 && runtime.restored && runtime.identity.bound().is_none() {
            assert_eq!(losses, 2);
            assert!(saw_unsigned && first_bound.is_some());
            assert_eq!(runtime.local_addr()?, bound);
            assert_eq!(runtime.epoch, allocation);
            assert_eq!(
                runtime.identity.selected() != Some(original_peer),
                changed_peer
            );
            assert_eq!(streams.len(), 2);
            assert!(streams[0].2, "old IPC stream remained open");
            assert!(runtime.rows.is_empty() && runtime.links.available());
            if let (Some(queue), Some(flow)) = (retired_queue, held_flow)
                && (runtime.rows.queue_mut(queue).is_some()
                    || !matches!(
                        runtime.rows.mark_incoming_written(flow),
                        Err(Protocol::Stale)
                    ))
            {
                return Err("identity replacement kept an original IPC route".into());
            }
            let mut captured = true;
            for (index, (_, bytes, _)) in streams.iter().enumerate() {
                let mut input = bytes.as_slice();
                let mut registered = false;
                while !input.is_empty() {
                    if input.len() < 4 {
                        if index == 0 {
                            assert_eq!(
                                input.len(),
                                old_exposed,
                                "old partial header lost its actual retirement receipt"
                            );
                        } else {
                            captured = false;
                        }
                        break;
                    }
                    let len = usize::from(u16::from_be_bytes([input[0], input[1]]));
                    if len < 4 {
                        return Err("invalid fixture IPC frame".into());
                    }
                    if len > input.len() {
                        if index == 0 {
                            assert_eq!(
                                input.len(),
                                old_exposed,
                                "old partial frame lost its actual retirement receipt"
                            );
                        } else {
                            captured = false;
                        }
                        break;
                    }
                    registered |=
                        matches!(Request::decode(&input[..len])?, Request::Register { .. });
                    input = &input[len..];
                }
                if index == 0 {
                    assert!(registered, "original lacked a whole-written REGISTER");
                } else {
                    captured &= registered;
                }
            }
            // A local whole-write receipt can precede the fixture reactor's
            // next readable turn. Keep reading the same original stream.
            if captured {
                break;
            }
        }
        assert!(
            Instant::now() < until,
            "source recovery stalled: profile={profile:?} accepted={accepted} losses={losses} cut={cut} rows={} ready={} restored={}",
            runtime.rows.len(),
            runtime.ready,
            runtime.restored
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let closed = runtime.shutdown(|_| {}).await;
    assert!(
        closed.cleanup.is_none(),
        "runtime cleanup failed: {closed:?}"
    );
    drop(connections);
    drop(connecting);
    peer.begin_close();
    let _closed = peer.close();
    Ok(())
}
#[test]
fn native_pils_replacement_retires_tls_drivers_and_keeps_endpoint_for_both_profiles()
-> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            case(crate::Profile::Raw, false).await?;
            case(crate::Profile::Raw, true).await?;
            #[cfg(feature = "h3-profile")]
            {
                case(crate::Profile::Http3, false).await?;
                case(crate::Profile::Http3, true).await?;
            }
            Ok(())
        })
}

//! Prepared and queued replies retain their original hard bounds.
use super::*;
use crate::{
    Manager,
    server::{Event, Server},
    test_support::Idle,
};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    credentials::UnixAccess,
    service::ServiceOptions,
};
use std::{
    sync::Arc,
    task::{Context, Poll, Waker},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn with_server(
    limits: Limits,
    run: impl FnOnce(&mut Server<'_, '_, Idle>, &tokio::runtime::Runtime) -> TestResult,
) -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    let mut business = gnunet_gns::Instance::new();
    let mut manager = Manager::new(&mut business, Idle, gnunet_gns::Limits::default())?;
    let mut frontend = crate::server::Instance::new();
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut server = Server::new(
        &mut frontend,
        &mut manager,
        clock,
        ServiceOptions::default(),
        UnixAccess::default(),
        limits,
    )?;
    run(&mut server, &runtime)
}

fn attach<'p>(
    server: &mut Server<'p, '_, Idle>,
) -> Result<(PeerId<'p>, TcpStream), Box<dyn std::error::Error>> {
    let (connection, remote) = connection()?;
    let peer = server.peers.attach(
        server.owner,
        server.peer_serial + 1,
        connection,
        server.limits,
    )?;
    server.peer_serial = peer.serial;
    Ok((peer, remote))
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The original prepared result must expire without relying on an older queued frame or a still-owned Manager query"
)]
fn prepared_result_keeps_native_expiry_after_manager_retirement() -> TestResult {
    with_server(Limits::default(), |server, _| {
        let (peer, mut remote) = attach(server)?;
        server
            .peers
            .edit(peer.slot, |client, _| {
                server.calls.insert_prepared(
                    client,
                    gns::WireId([1; 4]),
                    Instant::now() - Duration::from_secs(1),
                    ReplyPlan::new(Ok(vec![address()])),
                )
            })
            .ok_or(Fault::Stale)??;
        let event = server.native_expiry(&mut Context::from_waker(Waker::noop()))?;
        assert!(matches!(
            event,
            Some(Event::Closed {
                cause: Some(crate::server::Error::Protocol(Fault::Timeout)),
                ..
            })
        ));
        assert_eq!(server.peers(), 0);
        assert_eq!(server.calls(), 0);
        assert_eq!(
            remote.read(&mut [0; 1])?,
            0,
            "expired reply closes its original MQ without writing a new frame"
        );
        Ok(())
    })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "a completed write releases only the corresponding original call"
)]
fn duplicate_wire_ids_keep_independent_call_credit_through_slot_reuse() -> TestResult {
    let limits = Limits {
        output: gnunet_service_runtime::framing::Budget {
            frames: 1,
            bytes: 128,
        },
        ..Limits::default()
    };
    with_server(limits, |server, runtime| {
        let (peer, mut remote) = attach(server)?;
        let wire = gns::WireId([7; 4]);
        let hard = Instant::now() + Duration::from_secs(30);
        let new_call = |server: &mut Server<'_, '_, Idle>| {
            server
                .peers
                .edit(peer.slot, |client, _| {
                    server.calls.insert_prepared(
                        client,
                        wire,
                        hard,
                        ReplyPlan::new(Ok(vec![address()])),
                    )
                })
                .ok_or(Fault::Stale)?
        };
        let first = new_call(server)?;
        let second = new_call(server)?;
        assert!(matches!(server.replies()?, Some(Event::Reply { wire: id, .. }) if id == wire));
        assert!(
            server.replies()?.is_none(),
            "one original frame holds the output credit"
        );

        let write = |server: &mut Server<'_, '_, Idle>| -> TestResult {
            let result = runtime.block_on(poll_fn(|cx| {
                server
                    .poll_peers(cx, None)
                    .transpose()
                    .map_or(Poll::Pending, Poll::Ready)
            }))?;
            assert!(
                matches!(result, Event::Written { peer: id, wire: rid, complete: true, .. }
                if id == peer && rid == wire)
            );
            Ok(())
        };
        write(server)?;
        assert!(!server.calls.contains(first));
        assert!(server.calls.contains(second));

        let replacement = new_call(server)?;
        assert_eq!(first, replacement);
        assert!(matches!(server.replies()?, Some(Event::Reply { .. })));
        assert!(server.replies()?.is_none());
        write(server)?;
        assert!(!server.calls.contains(second));
        assert!(server.calls.contains(replacement));
        assert!(matches!(server.replies()?, Some(Event::Reply { .. })));
        write(server)?;
        assert_eq!(server.calls(), 0);
        let mut received = [0; 44 * 3];
        remote.read_exact(&mut received)?;
        for frame in received.as_chunks::<44>().0 {
            let result = gns::LookupResult::decode(frame, 1)?;
            assert_eq!(result.id(), wire);
            assert_eq!(result.records().len(), 1);
        }
        Ok(())
    })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "verify native close reports the actual prefix and original pending suffix"
)]
fn shorter_deadline_behind_partial_frame_retires_only_its_stream() -> TestResult {
    let limits = Limits {
        io_chunk_bytes: 3,
        ..Limits::default()
    };
    with_server(limits, |server, runtime| {
        let (peer, mut remote) = attach(server)?;
        let (other, _remote) = attach(server)?;
        let now = Instant::now();
        let wire = gns::WireId([4; 4]);
        let mut queue = |hard| {
            server
                .peers
                .edit(peer.slot, |stream, _| {
                    stream.try_queue(
                        Reply {
                            wire,
                            hard,
                            call: None,
                        },
                        gns::RESULT_HEADER_LEN,
                        |out| gns::encode_result(wire, &[], out),
                    )
                })
                .ok_or(Fault::Stale)?
        };
        assert!(queue(now + Duration::from_secs(30))?);
        assert!(queue(now + Duration::from_secs(60))?);
        assert!(queue(now - Duration::from_secs(1))?);
        let progress = server
            .peers
            .edit(peer.slot, |stream, _| {
                runtime.block_on(poll_fn(|cx| stream.poll_output(cx)))
            })
            .ok_or(Fault::Stale)??;
        assert!(!progress.complete);
        assert_eq!(progress.bytes, 3);

        let event = server.native_expiry(&mut Context::from_waker(Waker::noop()))?;
        assert!(matches!(
            event,
            Some(Event::Closed {
                peer: retired,
                cause: Some(crate::server::Error::Protocol(Fault::Timeout)),
                pending_frames: 3,
                pending_suffix_bytes: 33,
                partial_prefix_bytes: 3,
                ..
            }) if retired == peer
        ));
        assert!(
            server
                .peers
                .get(other.slot)
                .is_some_and(|row| row.id == other)
        );
        let mut wire = Vec::new();
        remote.read_to_end(&mut wire)?;
        assert_eq!(wire, [0, 12, 1]);
        Ok(())
    })
}

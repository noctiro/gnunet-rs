use super::{local_results::get, *};
use std::task::Waker;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check that a complete blocked frame retains its original deadline and resumes on new credit"
)]
fn parked_local_request_resumes_when_another_stream_releases_capacity() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let mut instances = Instances::default();
                let mut server = model_server_with_limits(&mut instances, None, |limits| {
                    limits.local.queries = 1;
                })?;
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let (_, first_slot, mut first) = local_socket(&mut server, &listener).await?;
                let (_, waiting_slot, mut waiting) = local_socket(&mut server, &listener).await?;
                let key = [0x82; 64];
                local_request(&mut server, first_slot, &mut first, &get(&key, 1, 65000)?).await?;

                let anchor = server.anchor()?;
                let mut idle = Context::from_waker(Waker::noop());
                let mut entropy = FixedEntropy;
                assert!(
                    server
                        .local_poll(&mut idle, anchor, &mut entropy)
                        .is_pending()
                );
                let request = get(&key, 2, 65000)?;
                waiting.write_all(&request).await?;
                while server
                    .locals
                    .get(waiting_slot)
                    .ok_or(Fault::Stale)?
                    .io
                    .frame()
                    .is_none()
                {
                    let event = poll_fn(|cx| server.local_poll(cx, anchor, &mut entropy)).await?;
                    assert!(matches!(event, Event::Activity(Provider::Local)));
                }
                let local = server.locals.get(waiting_slot).ok_or(Fault::Stale)?;
                let original_bound = local.input().ok_or(Fault::NotReady)?;
                assert!(
                    server
                        .local_poll(&mut idle, anchor, &mut entropy)
                        .is_pending()
                );
                let local = server.locals.get(waiting_slot).ok_or(Fault::Stale)?;
                assert_eq!(local.io.frame(), Some(request.as_slice()));
                assert!(local.input() == Some(original_bound));
                assert_eq!(server.report().requests, 1);

                let mut stop = [0; ipc::CONTROL_FIXED_LEN];
                ipc::Stop {
                    key: &key,
                    id: ipc::RequestId([1; 8]),
                }
                .encode(&mut stop)?;
                local_request(&mut server, first_slot, &mut first, &stop).await?;
                let event = poll_fn(|cx| server.local_poll(cx, anchor, &mut entropy)).await?;
                assert!(matches!(event, Event::Activity(Provider::Local)));
                let local = server.locals.get(waiting_slot).ok_or(Fault::Stale)?;
                assert!(local.io.frame().is_none() && local.input().is_none());
                assert_eq!(server.report().requests, 3);
                close_model(&mut server).await
            })
            .await?
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check independent alarm orders, actual native wake and replacement isolation"
)]
fn original_native_and_canonical_bounds_select_different_streams() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut instances = Instances::default();
            let mut server = model_server(&mut instances, None)?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let now = server.anchor()?.now;
            let canonical = Targets {
                until: now + 1,
                hard: Instant::now() + Duration::from_secs(30),
            };
            let (_, earlier_canonical, _first) =
                local_socket_with_bound(&mut server, &listener, Some(canonical)).await?;
            let native = Targets {
                until: now + 20_000_000,
                hard: Instant::now() + Duration::from_millis(50),
            };
            let (original, earlier_native, _second) =
                local_socket_with_bound(&mut server, &listener, Some(native)).await?;
            assert_eq!(server.locals.canonical_expired(now), None);
            assert_eq!(
                server.locals.canonical_expired(now + 1),
                Some(earlier_canonical)
            );
            let event = timeout(
                Duration::from_secs(8),
                poll_fn(|cx| match server.poll_native_guard(cx) {
                    Ok(None) => Poll::Pending,
                    Ok(Some(event)) => Poll::Ready(Ok(event)),
                    Err(error) => Poll::Ready(Err(error)),
                }),
            )
            .await??;
            assert!(
                matches!(event, Event::Error { provider: Provider::Local, cause }
                if matches!(cause.as_ref(), Cause::Protocol(Fault::Deadline)))
            );
            assert!(server.locals.get(earlier_native).is_none());
            assert!(server.locals.get(earlier_canonical).is_some());
            let (replacement, slot, _third) = local_socket(&mut server, &listener).await?;
            assert_eq!(slot, earlier_native);
            assert_ne!(original, replacement);
            server.close_local(earlier_canonical);
            assert_eq!(server.locals.canonical_expired(u64::MAX), None);
            assert!(
                server
                    .poll_native_guard(&mut Context::from_waker(Waker::noop()))?
                    .is_none()
            );
            assert_eq!(server.locals.destination(original), None);
            assert_eq!(server.locals.destination(replacement), Some(slot));
            close_model(&mut server).await
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Distinguish returned protocol credit from an actual native enqueue"
)]
fn staging_an_output_returns_protocol_credit_once_even_if_the_fifo_is_full() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut instances = Instances::default();
            let mut server = model_server(&mut instances, None)?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let (client, slot, _stream) = local_socket(&mut server, &listener).await?;
            let mut hello = [0; HEADER_LEN];
            ipc::encode_hello(None, false, &mut hello)?;
            server
                .locals
                .get_mut(slot)
                .ok_or(Fault::Stale)?
                .io
                .enqueue_copy(&hello, Origin { client }, Class::Ordinary)?;
            ipc::encode_hello(None, true, &mut hello)?;
            let now = server.anchor()?.now;
            let owner = server.owner.as_mut().ok_or(Fault::NotReady)?;
            let mut blocks = server
                .block_work
                .plugins(&server.blocks, server.limits.hello);
            owner.ingest_client(client, &hello, now, &mut blocks, &mut FixedEntropy)?;
            assert_eq!(owner.local_snapshot().output_frames, 1);
            assert!(server.local_output()?);
            assert!(!server.local_output()?);
            assert_eq!(
                server
                    .owner
                    .as_ref()
                    .ok_or(Fault::NotReady)?
                    .local_snapshot()
                    .output_frames,
                0
            );
            assert_eq!(
                server
                    .locals
                    .get(slot)
                    .ok_or(Fault::Stale)?
                    .io
                    .queued_frames(),
                1
            );
            close_model(&mut server).await
        })
}

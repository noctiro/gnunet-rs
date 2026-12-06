use super::*;
use gnunet_block::BlockType;

pub(super) fn get(key: &[u8; 64], id: u8, kind: u32) -> Result<[u8; ipc::GET_FIXED_LEN], Fault> {
    let mut bytes = [0; ipc::GET_FIXED_LEN];
    ipc::Get {
        options: 0,
        replication: 1,
        block_type: kind,
        key,
        id: ipc::RequestId([id; 8]),
        extended_query: &[],
    }
    .encode(&mut bytes)?;
    Ok(bytes)
}

#[test]
fn cached_replies_keep_the_original_put_body_across_native_writes() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let mut instances = Instances::default();
                let mut server = model_server(&mut instances, None)?;
                server
                    .blocks
                    .plugins
                    .push(gnunet_block::plugins::Plugin::Test);
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let (_, pub_slot, mut publisher) = local_socket(&mut server, &listener).await?;
                let (_, first_slot, mut first) = local_socket(&mut server, &listener).await?;
                let (_, second_slot, mut second) = local_socket(&mut server, &listener).await?;
                let key = [0x65; 64];
                let payload = vec![0x76; 32 * 1024];
                let expiry = server.anchor()?.now + 10_000_000;
                let mut put = vec![0; ipc::PUT_FIXED_LEN + payload.len()];
                ipc::Put {
                    block_type: BlockType::TEST.0,
                    options: u32::from(RouteOptions::DEMULTIPLEX_EVERYWHERE.bits()),
                    replication: 1,
                    expiration: AbsoluteTime::from_micros(expiry),
                    key: &key,
                    payload: &payload,
                }
                .encode(&mut put)?;
                local_request(&mut server, pub_slot, &mut publisher, &put).await?;
                let len = ipc::RESULT_FIXED_LEN + payload.len();
                for (id, slot, client) in
                    [(1, first_slot, &mut first), (2, second_slot, &mut second)]
                {
                    let request = get(&key, id, BlockType::TEST.0)?;
                    local_request(&mut server, slot, client, &request).await?;
                    let local = server.locals.get_mut(slot).ok_or(Fault::Stale)?;
                    local.io.reserve(len, Class::Ordinary)?;
                    let before = local.io.retained_storage_bytes()?;
                    assert!(server.local_output()?);
                    let local = server.locals.get(slot).ok_or(Fault::Stale)?;
                    assert_eq!(local.io.charged_bytes(), len);
                    assert_eq!(
                        local.io.retained_storage_bytes()? - before,
                        len + ipc::PUT_FIXED_LEN
                    );
                }
                let owner = server.owner.as_mut().ok_or(Fault::NotReady)?;
                let mut blocks = server
                    .block_work
                    .plugins(&server.blocks, server.limits.hello);
                owner.tick(expiry + 1, &mut blocks, &mut FixedEntropy)?;
                assert_eq!(owner.local_snapshot().cache_bytes, 0);
                assert_eq!(owner.put_stats().payload_bytes, 0);
                for (id, slot, client) in
                    [(1, first_slot, &mut first), (2, second_slot, &mut second)]
                {
                    let mut wire = vec![0; len];
                    let local = server.locals.get_mut(slot).ok_or(Fault::Stale)?;
                    drain_local(local, client, &mut wire).await?;
                    assert_eq!(local.io.charged_bytes(), 0);
                    let result = ipc::ResultMessage::decode(&wire)?;
                    assert_eq!(result.key, &key);
                    assert_eq!(result.id, ipc::RequestId([id; 8]));
                    assert_eq!(result.payload, payload);
                }
                close_model(&mut server).await
            })
            .await?
        })
}

#[test]
fn query_and_monitor_stop_prune_only_their_blocked_deliveries() -> TestResult {
    for monitor_count in [1, 2] {
        query_and_monitor_stop(monitor_count)?;
    }
    Ok(())
}

fn query_and_monitor_stop(monitor_count: usize) -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let mut instances = Instances::default();
                let mut server = model_server(&mut instances, None)?;
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let (a, first_slot, mut first) = local_socket(&mut server, &listener).await?;
                let (_, second_slot, mut second) = local_socket(&mut server, &listener).await?;
                let (_, mon1_slot, mut monitor1) = local_socket(&mut server, &listener).await?;
                let (_, mon2_slot, mut monitor2) = local_socket(&mut server, &listener).await?;
                let key = [0x35; 64];
                let monitor = ipc::Monitor {
                    block_type: 65000,
                    get: 0,
                    get_response: 1,
                    put: 0,
                    key: Some(&key),
                };
                let mut start = [0; ipc::CONTROL_FIXED_LEN];
                let mut stop_monitor = [0; ipc::CONTROL_FIXED_LEN];
                monitor.encode(false, &mut start)?;
                monitor.encode(true, &mut stop_monitor)?;
                for (slot, stream) in [
                    (first_slot, &mut first),
                    (mon1_slot, &mut monitor1),
                    (mon2_slot, &mut monitor2),
                ]
                .into_iter()
                .take(monitor_count + 1)
                {
                    local_request(&mut server, slot, stream, &start).await?;
                }
                for id in [4, 5] {
                    local_request(&mut server, first_slot, &mut first, &get(&key, id, 65000)?)
                        .await?;
                }
                local_request(&mut server, second_slot, &mut second, &get(&key, 6, 65000)?).await?;

                let anchor = server.anchor()?;
                let payload = vec![0x36; 32 * 1024];
                let expiration = anchor.now + 5_000_000;
                let wire = response(&key, expiration, &payload)?;
                let owner = server.owner.as_mut().ok_or(Fault::NotReady)?;
                let upstream = owner.connect_peer([2; 32])?;
                let mut blocks = server
                    .block_work
                    .plugins(&server.blocks, server.limits.hello);
                owner.ingest_peer(upstream, &wire, anchor.now, &mut blocks, &mut FixedEntropy)?;

                assert!(server.local_output()?);
                assert!(!server.local_output()?, "the next query shares a full FIFO");
                let frame_len = ipc::RESULT_FIXED_LEN + payload.len();
                let mut first_bytes = vec![0; frame_len];
                let first_local = server.locals.get_mut(first_slot).ok_or(Fault::Stale)?;
                let progress = poll_fn(|cx| first_local.io.poll_write(cx)).await?;
                assert_eq!(progress.origin.client, a);
                assert!(!progress.complete);
                first.read_exact(&mut first_bytes[..progress.bytes]).await?;

                for id in [4, 5] {
                    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
                    ipc::Stop {
                        key: &key,
                        id: ipc::RequestId([id; 8]),
                    }
                    .encode(&mut stop)?;
                    local_request(&mut server, first_slot, &mut first, &stop).await?;
                }
                assert!(
                    server.local_output()?,
                    "STOP lets the next original recipient proceed"
                );
                assert!(
                    !server.local_output()?,
                    "the first monitor still shares the full FIFO"
                );
                local_request(&mut server, first_slot, &mut first, &stop_monitor).await?;
                for _ in 0..monitor_count {
                    assert!(server.local_output()?);
                }
                assert!(!server.local_output()?);
                let notice = ipc::MonitorResult {
                    block_type: 65000,
                    options: 0,
                    expiration: AbsoluteTime::from_micros(expiration),
                    key: &key,
                    truncated_peer: None,
                    put_path: Path::empty(),
                    get_path: Path::empty(),
                    payload: &payload,
                };
                let mut expected_notice = vec![0; notice.encoded_len()?];
                notice.encode(&mut expected_notice)?;
                for (slot, stream) in [(mon1_slot, &mut monitor1), (mon2_slot, &mut monitor2)]
                    .into_iter()
                    .take(monitor_count)
                {
                    let mut bytes = vec![0; expected_notice.len()];
                    drain_local(
                        server.locals.get_mut(slot).ok_or(Fault::Stale)?,
                        stream,
                        &mut bytes,
                    )
                    .await?;
                    assert_eq!(bytes, expected_notice);
                }
                let mut second_bytes = vec![0; frame_len];
                drain_local(
                    server.locals.get_mut(second_slot).ok_or(Fault::Stale)?,
                    &mut second,
                    &mut second_bytes,
                )
                .await?;
                let first_local = server.locals.get_mut(first_slot).ok_or(Fault::Stale)?;
                assert_eq!(first_local.io.remaining_bytes(), frame_len - progress.bytes);
                drain_local(first_local, &mut first, &mut first_bytes[progress.bytes..]).await?;
                for (bytes, id) in [(&first_bytes, 4), (&second_bytes, 6)] {
                    let reply = ipc::ResultMessage::decode(bytes)?;
                    assert_eq!(reply.key, &key);
                    assert_eq!(reply.id, ipc::RequestId([id; 8]));
                    assert_eq!(reply.payload, payload);
                }
                assert_eq!(first_local.io.queued_frames(), 0);
                close_model(&mut server).await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await??;
            Ok(())
        })
}

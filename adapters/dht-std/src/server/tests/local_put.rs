use super::*;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Compare originally captured native deadlines across real FIFO admissions"
)]
fn first_native_admission_removes_only_its_put_deadline() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let mut instances = Instances::default();
                let mut server = model_server(&mut instances, None)?;
                let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                attach_ip(&mut server, [2; 32], &first).await?;
                attach_ip(&mut server, [3; 32], &second).await?;
                let client = server
                    .owner
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .connect_client()?;
                for (tag, replication) in [(1, 2), (2, 1)] {
                    let anchor = server.anchor()?;
                    let mut wire = [0; ipc::PUT_FIXED_LEN + 1];
                    ipc::Put {
                        block_type: 65_000,
                        options: 0,
                        replication,
                        expiration: AbsoluteTime::from_micros(anchor.now + 10_000_000),
                        key: &[tag; 64],
                        payload: &[tag],
                    }
                    .encode(&mut wire)?;
                    let mut blocks = server
                        .block_work
                        .plugins(&server.blocks, server.limits.hello);
                    server
                        .owner
                        .as_mut()
                        .ok_or(Fault::NotReady)?
                        .ingest_client(client, &wire, anchor.now, &mut blocks, &mut FixedEntropy)?;
                    server.sync_jobs(anchor)?;
                }
                let owner = server.owner.as_ref().ok_or(Fault::NotReady)?;
                let [submitted, waiting] = owner.unrouted_puts().collect::<Vec<_>>()[..] else {
                    return Err(Fault::Conflict.into());
                };
                assert_eq!(
                    owner
                        .jobs()
                        .filter(|job| job.put == Some(submitted.put))
                        .count(),
                    2
                );
                let bound = server.puts.get(waiting.put)?.bound;

                for _ in 0..2 {
                    assert!(server.work()?);
                    assert!(server.puts.get(submitted.put).is_err());
                    assert_eq!(server.report.unrouted_puts.submitted, 1);
                    assert_eq!(server.report.unrouted_puts.retained, 1);
                    let waiting = server.puts.get(waiting.put)?.bound;
                    assert_eq!((waiting.until, waiting.hard), (bound.until, bound.hard));
                    let event = next(&mut server).await?;
                    assert!(matches!(
                        event,
                        crate::ip::Event::Finished {
                            outcome: crate::ip::Outcome::Written,
                            ..
                        }
                    ));
                    server.ip_event(event)?;
                }
                let owner = server.owner.as_ref().ok_or(Fault::NotReady)?;
                assert_eq!(
                    owner.jobs().next().and_then(|job| job.put),
                    Some(waiting.put)
                );
                close_model(&mut server).await
            })
            .await?
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Compare the original socket allocation and its forwarded payload"
)]
fn large_ipc_put_moves_its_payload_and_advances_the_reader() -> TestResult {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(8), async {
                let mut instances = Instances::default();
                let mut server = model_server(&mut instances, None)?;
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let (_, slot, mut client) = local_socket(&mut server, &listener).await?;
                server
                    .owner
                    .as_mut()
                    .ok_or(Fault::NotReady)?
                    .connect_peer([2; 32])?;
                let anchor = server.anchor()?;
                let payload = vec![0x68; 32 * 1024];
                let mut wire = vec![0; ipc::PUT_FIXED_LEN + payload.len()];
                ipc::Put {
                    block_type: 65000,
                    options: 0,
                    replication: 1,
                    expiration: AbsoluteTime::from_micros(anchor.now + 10_000_000),
                    key: &[3; 64],
                    payload: &payload,
                }
                .encode(&mut wire)?;
                read_local_request(&mut server, slot, &mut client, &wire).await?;
                let local = server.locals.get(slot).ok_or(Fault::Stale)?;
                let ptr = local.io.frame().ok_or(Fault::NotReady)?[ipc::PUT_FIXED_LEN..].as_ptr();
                assert!(server.process_local(slot, anchor, &mut FixedEntropy)?);
                assert!(
                    server
                        .locals
                        .get(slot)
                        .ok_or(Fault::Stale)?
                        .io
                        .frame()
                        .is_none()
                );
                let owner = server.owner.as_ref().ok_or(Fault::NotReady)?;
                assert_eq!(owner.put_stats().payload_bytes, wire.len());
                assert_eq!(owner.local_snapshot().cache_records, 0);
                let Work::Send { frame, .. } = owner.work().next().ok_or(Fault::NotReady)? else {
                    return Err(Fault::Conflict.into());
                };
                assert_eq!(frame.slices()[1].as_ptr(), ptr);
                assert_eq!(frame.slices()[1], payload);

                let mut monitor = [0; ipc::MONITOR_LEN];
                ipc::Monitor {
                    block_type: 65000,
                    get: 0,
                    get_response: 0,
                    put: 1,
                    key: None,
                }
                .encode(false, &mut monitor)?;
                local_request(&mut server, slot, &mut client, &monitor).await?;
                assert_eq!(
                    server
                        .owner
                        .as_ref()
                        .ok_or(Fault::NotReady)?
                        .local_snapshot()
                        .monitors,
                    1
                );
                close_model(&mut server).await
            })
            .await?
        })
}

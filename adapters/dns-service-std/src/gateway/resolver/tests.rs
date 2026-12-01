#![expect(
    clippy::panic_in_result_fn,
    reason = "Verify original job ownership and exact received bytes over a private UDP socket"
)]

use super::*;
use crate::core::{Instance, Limits, Query, Work};
use std::{future::poll_fn, net::Ipv4Addr, time::Duration};
use tokio::{net::UdpSocket, runtime::Builder, time::timeout};

const QUERY: [u8; 29] =
    *b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01";

fn queue<'id>(
    jobs: &mut ResolverJobs<'id>,
    stub: &mut Upstream,
    engine: &mut Engine<'id>,
    request: Request<'id>,
    report: &mut GatewayReport,
) -> Result<RequestId, Error> {
    assert_eq!(engine.next_work(request)?, Work::Resolve(request));
    match jobs.queue(stub, engine, request, report)? {
        Some(GatewayProgress::ResolverQueued {
            request: admitted,
            native,
        }) if admitted == request => Ok(native),
        _ => Err(Fault::Conflict.into()),
    }
}

#[test]
fn one_slot_preserves_live_query_and_admits_waiter_after_valid_answer()
-> Result<(), Box<dyn std::error::Error>> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            timeout(Duration::from_secs(3), async {
                let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let peer_addr = peer.local_addr()?;
                let mut stub = Upstream::start(1, 512)?;
                stub.add_dns_sa(peer_addr)?;
                stub.set_retry(gnunet_types::Duration(u64::MAX))?;
                let instance = Instance::new();
                let mut engine = Engine::new(&instance, Limits::default())?;
                let source = engine.attach_source()?;
                let mut jobs = ResolverJobs::new(stub.slot_count())?;
                let mut report = GatewayReport::default();

                let request = engine.intercept(source, Query::decode(&QUERY)?, 1, 100)?;
                let native = queue(&mut jobs, &mut stub, &mut engine, request, &mut report)?;
                let mut second_query = QUERY;
                second_query[0] = 0x56;
                let second = engine.intercept(source, Query::decode(&second_query)?, 2, 125)?;
                assert_eq!(engine.next_work(second)?, Work::Resolve(second));
                let mut round = engine.provider_round(!stub.vacant_admission_blocked(), false);
                assert_eq!(engine.next_provider_request(&mut round), None);
                assert!(
                    jobs.queue(&mut stub, &mut engine, second, &mut report)?
                        .is_none()
                );
                assert_eq!(report.resolver_queries, 1);
                assert_eq!(report.resolver_refusals, 0);
                assert_eq!(engine.deadline(second)?, 125);

                let mut reply = QUERY;
                reply[2] |= 0x80;
                let mut sent = None;
                stub.drive(None, |event| match event {
                    Event::Sent {
                        request, result, ..
                    } if request == native => {
                        sent = Some(result);
                        Flow::Return
                    }
                    _ => Flow::Continue,
                })
                .await?;
                assert_eq!(sent.ok_or(Fault::NotReady)??, QUERY.len());
                let mut query = [0; 512];
                let (len, address) = peer.recv_from(&mut query).await?;
                assert_eq!(&query[..len], &QUERY);

                let mut unrelated = reply;
                unrelated[13] = b'X';
                peer.send_to(&unrelated, address).await?;
                let progress =
                    poll_fn(|cx| jobs.poll(&mut stub, &mut engine, cx, &mut report)).await?;
                assert!(matches!(progress, GatewayProgress::ResolverDiscarded {
                native: observed, reason: Fault::Authentication,
            } if observed == native));
                assert_eq!(engine.payload(request)?, QUERY);
                assert_eq!(report.resolver_discarded, 1);
                assert_eq!(stub.pending_requests(), 1);
                assert!(stub.vacant_admission_blocked());

                peer.send_to(&reply, address).await?;
                let progress =
                    poll_fn(|cx| jobs.poll(&mut stub, &mut engine, cx, &mut report)).await?;
                assert!(matches!(progress, GatewayProgress::Activity));
                assert_eq!(report.resolver_answers, 1);
                assert_eq!(stub.pending_requests(), 0);
                assert!(jobs.drain().next().is_none());
                assert_eq!(engine.payload(request)?, reply);
                assert_eq!(engine.next_work(request)?, Work::Source { request, source });

                let mut round = engine.provider_round(!stub.vacant_admission_blocked(), false);
                assert_eq!(engine.next_provider_request(&mut round), Some(second));
                let next = queue(&mut jobs, &mut stub, &mut engine, second, &mut report)?;
                assert_eq!(index(next), index(native));
                assert_ne!(next, native);
                assert_eq!(engine.deadline(second)?, 125);
                assert_eq!(report.resolver_queries, 2);
                assert_eq!(
                    jobs.apply_reply(
                        &mut engine,
                        UnverifiedDatagram {
                            request: native,
                            source: peer_addr,
                            bytes: &reply,
                        }
                    ),
                    Err(Fault::StaleGeneration)
                );
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await?
        })
}

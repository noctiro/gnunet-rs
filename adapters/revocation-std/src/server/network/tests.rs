#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert real CORE and SETU source retirement"
)]

use super::{Instances, Limits, Network, Send, Sources, Sync, core, later, setu, until};
use crate::test_support::{TestDir, TestResult};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    local::Listener,
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::core::Response;
use std::{future::poll_fn, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, time::Instant};

#[test]
fn core_loss_keeps_send_and_union_owners_until_their_original_retirement() -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            let root = TestDir::new()?;
            let core_path = root.0.join("core");
            let setu_path = root.0.join("setu");
            let core_listener = Listener::bind(&core_path)?;
            let setu_listener = Listener::bind(&setu_path)?;
            let clock = Arc::new(SystemClock);
            let mut core = core::Instance::new();
            let setu = setu::Instance::new();
            let order = core::ClassOrder::Little;
            let limits = Limits {
                peers: 1,
                ..Limits::default()
            };
            let mut network = Network::new(
                Instances {
                    core: &mut core,
                    setu: &setu,
                },
                Sources {
                    core: EndpointSource::unix_with_clock(core_path, clock.clone()),
                    setu: EndpointSource::unix_with_clock(setu_path, clock.clone()),
                    core_order: order,
                },
                limits,
                order,
            )?;
            while network.core.epoch().is_none() {
                poll_fn(|cx| network.core_step(cx, None, &mut |_| {})).await?;
            }
            let (mut core_socket, _) = core_listener.accept().await?;
            let identity = core::PeerId([2; 32]);
            for reply in [
                Response::InitReply {
                    identity: core::PeerId([1; 32]),
                    class: core::PeerClass::SERVER,
                },
                Response::Connected {
                    peer: identity,
                    class: core::PeerClass::ROUTER,
                },
            ] {
                let mut frame = [0; 64];
                let len = reply.encode(&mut frame, order)?;
                core_socket.write_all(&frame[..len]).await?;
            }
            while network.peers.is_empty() {
                poll_fn(|cx| network.core_step(cx, None, &mut |_| {})).await?;
            }

            let now = clock.sample()?.now.as_micros();
            assert!(network.setup(now)?);
            while !network.set_ready {
                poll_fn(|cx| network.set_step(cx, None, &mut |_| {})).await?;
            }
            let (_setu_socket, _) = setu_listener.accept().await?;
            let deadline = until(now, limits.operation_lifetime)?;
            let hard = later(Instant::now(), limits.operation_lifetime)?;
            let operation = network.set.as_mut().ok_or(Fault::Stale)?.evaluate(
                identity.0,
                network.app,
                Default::default(),
                None,
                deadline,
            )?;
            network.peers[0].sync[0] = Some(Sync {
                id: operation,
                epoch: network.set_epoch.ok_or(Fault::Stale)?,
                hard,
                drain: None,
            });
            let peer = network.peers[0].core.ok_or(Fault::Stale)?;
            let msg = core::Message::copy_from(&[0, 4, 2, 126])?;
            let send = network
                .core
                .send(peer, 0, deadline, msg)
                .map_err(|r| r.reason)?;
            network.peers[0].send = Some(Send {
                id: send,
                epoch: network.core.epoch().ok_or(Fault::Stale)?,
                peer,
                index: 0,
                hard,
                drain: None,
            });

            drop(core_socket);
            while network
                .peers
                .first()
                .is_some_and(|peer| peer.core.is_some())
            {
                poll_fn(|cx| network.core_step(cx, None, &mut |_| {})).await?;
            }
            assert!(
                network
                    .peers
                    .first()
                    .is_some_and(|peer| peer.send.is_some())
            );
            assert!(matches!(
                network.reserve_peer([3; 32]),
                Err(Fault::Capacity)
            ));
            while network
                .peers
                .first()
                .is_some_and(|peer| peer.send.is_some())
            {
                poll_fn(|cx| network.core_step(cx, None, &mut |_| {})).await?;
            }
            assert!(network.union_location(operation).is_some());
            network.stop_set(&mut |_| {})?;
            assert!(network.peers.is_empty());
            assert_eq!(network.reserve_peer([3; 32])?, None);
            assert_eq!(network.metrics().values()[..2], [1, 1]);
            network.close(&mut |_| {})?;
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await?
    })
}

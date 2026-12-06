use super::{Communicator, Error, HostError, Service, ServiceCause, Time};
use crate::{Capacity, ManagerCapacity, ServiceConnections, test_support::pair};
use gnunet_service_runtime::{connection::Connection, framing::MAX_MESSAGE_SIZE};
use std::{error::Error as _, future::poll_fn, io, task::Poll, time::Duration};
use tokio::{io::AsyncWriteExt, time::timeout};

#[tokio::test(flavor = "current_thread")]
async fn service_failure_retires_only_the_original_stream() -> Result<(), Box<dyn std::error::Error>>
{
    for service in [Service::Peerstore, Service::Transport] {
        for native in [false, true] {
            for exhausted in [false, true] {
                let (peerstore, peerstore_remote) = pair().await?;
                let (transport, transport_remote) = pair().await?;
                let mut owner = Communicator::new(
                    ServiceConnections {
                        peerstore: Connection::from_tcp(peerstore),
                        transport: Connection::from_tcp(transport),
                    },
                    Capacity {
                        ipc_bytes: MAX_MESSAGE_SIZE,
                        ipc_frames: 1,
                        callbacks: 1,
                    },
                    ManagerCapacity {
                        sessions: 1,
                        pending_sends: 1,
                        commands: 1,
                    },
                )?;
                let (mut failed, _live) = match service {
                    Service::Peerstore => (peerstore_remote, transport_remote),
                    Service::Transport => (transport_remote, peerstore_remote),
                };
                let _failed = if native {
                    drop(failed);
                    None
                } else {
                    // A frame shorter than its own header is a protocol failure.
                    failed.write_all(&[0, 3, 0, 0]).await?;
                    Some(failed)
                };
                let before = if exhausted { u64::MAX } else { 0 };
                match service {
                    Service::Peerstore => owner.peerstore_epoch = before,
                    Service::Transport => owner.transport_epoch = before,
                }

                let time = Time { now: 0, signed: 0 };
                let error = timeout(
                    Duration::from_secs(2),
                    poll_fn(|cx| match owner.poll_service_read(cx, time, service) {
                        Poll::Ready(Err(error)) => Poll::Ready(error),
                        Poll::Ready(Ok(_)) => {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                        Poll::Pending => Poll::Pending,
                    }),
                )
                .await?;
                assert_eq!(
                    error.transport_io_retired(),
                    service == Service::Transport && native && !exhausted
                );
                let primary = error
                    .source()
                    .and_then(|source| source.downcast_ref::<ServiceCause>())
                    .ok_or("missing original service cause")?;
                match primary {
                    ServiceCause::Io(error) if native => {
                        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                    }
                    ServiceCause::Protocol(error) if !native => {
                        assert_eq!(*error, Error::Malformed);
                    }
                    _ => return Err("incorrect original service cause".into()),
                }
                let after = before.saturating_add(1);
                let failure = match (service, error) {
                    (Service::Peerstore, HostError::Peerstore(failure)) => {
                        assert!(!owner.peerstore.online());
                        assert!(owner.transport.online());
                        assert_eq!((owner.peerstore_epoch, owner.transport_epoch), (after, 0));
                        failure
                    }
                    (Service::Transport, HostError::Transport(failure)) => {
                        assert!(owner.peerstore.online());
                        assert!(!owner.transport.online());
                        assert_eq!((owner.peerstore_epoch, owner.transport_epoch), (0, after));
                        failure
                    }
                    _ => return Err("retired an unrelated service".into()),
                };
                assert_eq!(failure.retirement, exhausted.then_some(Error::Capacity));
            }
        }
    }
    Ok(())
}

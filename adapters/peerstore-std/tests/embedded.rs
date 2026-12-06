//! Official monitor credit and STORE receipts on real embedded connections.

use gnunet_peerstore::{Envelope, Filter, Monitor, Record, Request, Response, Row, Storage};
use gnunet_peerstore_host::embedded::{Instance, Server};
use gnunet_service_runtime::connection::Connection;
use gnunet_types::Error;
use std::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

type Failure = Box<dyn std::error::Error>;
const FILTER: Filter<'static> = Filter {
    peer: Some([7; 32]),
    subsystem: Some(b"peerstore"),
    key: Some(b"peerstore-peer-hello-uri"),
};

fn record(value: &[u8]) -> Record<'_> {
    Record {
        peer: [7; 32],
        expiry: u64::MAX,
        subsystem: FILTER.subsystem,
        key: FILTER.key,
        value,
    }
}

fn store_request(rid: u32, value: &[u8]) -> Request<'_> {
    Request::Store(Envelope {
        rid,
        options: 0,
        reserved: 0,
        record: record(value),
    })
}

#[derive(Default)]
struct Records(Vec<Vec<u8>>);

impl Storage for Records {
    fn store(&mut self, value: Record<'_>, replace: bool) -> Result<u64, Error> {
        if !FILTER.matches(value) || replace {
            return Err(Error::InvalidInput);
        }
        self.0.push(value.value.to_vec());
        u64::try_from(self.0.len()).map_err(|_| Error::Overflow)
    }

    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error> {
        let index = usize::try_from(after).map_err(|_| Error::Overflow)?;
        Ok(self
            .0
            .get(index)
            .map(|value| record(value))
            .filter(|record| filter.matches(*record))
            .map(|record| Row {
                sequence: after + 1,
                record,
            }))
    }

    fn expire(&mut self, _now: u64) -> Result<u64, Error> {
        Ok(0)
    }
}

async fn connect(server: &mut Server<'_>, listener: &TcpListener) -> Result<TcpStream, Failure> {
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (accepted, _) = listener.accept().await?;
    server.admit(Connection::from_tcp(accepted))?;
    Ok(client)
}

async fn send(stream: &mut (impl AsyncWrite + Unpin), request: Request<'_>) -> Result<(), Failure> {
    let mut buffer = [0; 256];
    let bytes = request.encode(&mut buffer)?;
    stream.write_all(&buffer[..bytes]).await?;
    Ok(())
}

async fn receive(stream: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>, Failure> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let bytes = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if bytes < header.len() {
        return Err(Error::Malformed.into());
    }
    let mut frame = vec![0; bytes];
    frame[..header.len()].copy_from_slice(&header);
    stream.read_exact(&mut frame[header.len()..]).await?;
    Ok(frame)
}

fn monitor_record(frame: &[u8], value: &[u8]) -> Result<(), Failure> {
    let Response::Record(envelope) = Response::decode(frame)? else {
        return Err(Error::Malformed.into());
    };
    assert_eq!(envelope.rid, 0);
    assert_eq!(envelope.record, record(value));
    Ok(())
}

async fn drive(
    server: &mut Server<'_>,
    storage: Option<&mut Records>,
    work: impl Future<Output = Result<(), Failure>>,
) -> Result<(), Failure> {
    let mut work = pin!(work);
    drive_until(server, storage, |_, cx| work.as_mut().poll(cx)).await
}

async fn drive_until(
    server: &mut Server<'_>,
    mut storage: Option<&mut Records>,
    mut completion: impl FnMut(&Server<'_>, &mut Context<'_>) -> Poll<Result<(), Failure>>,
) -> Result<(), Failure> {
    tokio::time::timeout(
        Duration::from_secs(3),
        poll_fn(|cx| {
            for _ in 0..32 {
                if let Poll::Ready(result) = completion(server, cx) {
                    return Poll::Ready(result);
                }
                match server.poll_step(cx, storage.as_deref_mut()) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => return Poll::Pending,
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }),
    )
    .await?
}

#[test]
fn monitor_scans_and_notifies_once_per_commit_across_storage_handoff() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let mut instance = Instance::new();
            let mut server = Server::new(&mut instance, 3)?;
            let mut records = Records::default();
            let mut writer = connect(&mut server, &listener).await?;
            let mut monitor = connect(&mut server, &listener).await?;
            drive(&mut server, Some(&mut records), async {
                send(&mut writer, store_request(1, b"snapshot")).await?;
                assert_eq!(
                    Response::decode(&receive(&mut writer).await?)?,
                    Response::StoreResult { rid: 1, result: 1 },
                );
                send(
                    &mut monitor,
                    Request::MonitorStart(Monitor {
                        rid: 2,
                        filter: FILTER,
                        iterate_first: true,
                    }),
                )
                .await?;
                monitor_record(&receive(&mut monitor).await?, b"snapshot")?;
                send(&mut monitor, Request::MonitorNext { limit: 2 }).await?;
                assert_eq!(
                    Response::decode(&receive(&mut monitor).await?)?,
                    Response::MonitorSync,
                );
                Ok(())
            })
            .await?;

            // While storage is exclusively held elsewhere, the independent
            // monitor still completes its original no-scan barrier.
            let mut unrelated = connect(&mut server, &listener).await?;
            send(&mut writer, store_request(3, b"ipc")).await?;
            drive(&mut server, None, async {
                send(
                    &mut unrelated,
                    Request::MonitorStart(Monitor {
                        rid: 4,
                        filter: Filter {
                            key: Some(b"another-key"),
                            ..FILTER
                        },
                        iterate_first: false,
                    }),
                )
                .await?;
                assert_eq!(
                    Response::decode(&receive(&mut unrelated).await?)?,
                    Response::MonitorSync,
                );
                Ok(())
            })
            .await?;
            assert_eq!(server.requests(), 4);
            assert_eq!(records.0.len(), 1);

            drive(&mut server, Some(&mut records), async {
                assert_eq!(
                    Response::decode(&receive(&mut writer).await?)?,
                    Response::StoreResult { rid: 3, result: 1 },
                );
                monitor_record(&receive(&mut monitor).await?, b"ipc")
            })
            .await?;
            assert_eq!(records.0.len(), 2);

            let external = record(b"external");
            records.store(external, false)?;
            server.externally_committed(external)?;
            drive(&mut server, Some(&mut records), async {
                monitor_record(&receive(&mut monitor).await?, b"external")
            })
            .await?;
            assert_eq!(server.requests(), 5);
            server.shutdown()?;
            assert_eq!(monitor.read(&mut [0]).await?, 0);
            Ok(())
        })
}

#[cfg(unix)]
#[test]
fn live_monitor_delivers_embedded_commit_burst_in_order() -> Result<(), Failure> {
    use tokio::net::UnixStream;

    const BURST: [&[u8]; 3] = [b"first", b"second", b"third"];
    const IPC: &[u8] = b"writer";
    const LATER: &[u8] = b"later";

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut instance = Instance::new();
            let mut server = Server::new(&mut instance, 2)?;
            let mut records = Records::default();
            let (mut monitor, monitor_owner) = UnixStream::pair()?;
            server.admit(Connection::from_unix(monitor_owner))?;
            let (mut writer, writer_owner) = UnixStream::pair()?;
            server.admit(Connection::from_unix(writer_owner))?;

            drive(&mut server, None, async {
                send(
                    &mut monitor,
                    Request::MonitorStart(Monitor {
                        rid: 1,
                        filter: FILTER,
                        iterate_first: false,
                    }),
                )
                .await?;
                assert_eq!(
                    Response::decode(&receive(&mut monitor).await?)?,
                    Response::MonitorSync,
                );
                Ok(())
            })
            .await?;

            send(
                &mut monitor,
                Request::MonitorNext {
                    limit: u64::try_from(BURST.len() + 2)?,
                },
            )
            .await?;
            drive_until(&mut server, None, |server, _| {
                if server.requests() == 2 {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .await?;

            // The storage owner can commit several records before polling IPC again.
            for value in BURST {
                let committed = record(value);
                records.store(committed, false)?;
                server.externally_committed(committed)?;
            }

            drive(&mut server, Some(&mut records), async {
                send(&mut writer, store_request(2, IPC)).await?;
                assert_eq!(
                    Response::decode(&receive(&mut writer).await?)?,
                    Response::StoreResult { rid: 2, result: 1 },
                );
                for value in BURST.into_iter().chain([IPC]) {
                    monitor_record(&receive(&mut monitor).await?, value)?;
                }
                Ok(())
            })
            .await?;

            let later = record(LATER);
            records.store(later, false)?;
            server.externally_committed(later)?;
            drive(&mut server, Some(&mut records), async {
                monitor_record(&receive(&mut monitor).await?, LATER)
            })
            .await?;
            assert_eq!(server.requests(), 3);
            assert!(
                records
                    .0
                    .iter()
                    .map(Vec::as_slice)
                    .eq(BURST.into_iter().chain([IPC, LATER]))
            );
            server.shutdown()?;
            assert_eq!(monitor.read(&mut [0]).await?, 0);
            Ok(())
        })
}

//! Private local IPC, original worker and restart with public structural fixtures.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
use gnunet_identity::{KeyType, SecretKeyView};
use gnunet_identity_host::{
    backend, database,
    server::{Limits, Ports, Progress, Server},
    worker::Worker,
};
use gnunet_native::filesystem::Directory;
use gnunet_service_runtime::local::{Listener as LocalListener, Stream};
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    service::{Listener, ServiceOptions},
};
use gnunet_wire::official::identity::{Request, Response};
#[cfg(windows)]
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    error::Error,
    future::{Future, poll_fn},
    path::PathBuf,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[path = "native_inventory/reactor.rs"]
mod reactor;
#[path = "native_inventory/recovery.rs"]
mod recovery;

type Failure = Box<dyn Error>;
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> std::io::Result<Self> {
        let mut nonce = [0; 16];
        gnunet_native::entropy::fill(&mut nonce)?;
        let parent = std::env::temp_dir();
        let name = format!("gn-id-{:032x}", u128::from_be_bytes(nonce));
        Directory::open(&parent)?.create_private_directory(std::ffi::OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}
fn listen(path: &std::path::Path) -> std::io::Result<LocalListener> {
    #[cfg(unix)]
    {
        LocalListener::bind(path)
    }
    #[cfg(windows)]
    {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.bind(&SockAddr::unix(path)?)?;
        socket.listen(16)?;
        LocalListener::from_bound_socket(socket)
    }
}
async fn send(stream: &mut Stream, request: Request<'_>) -> Result<(), Failure> {
    let mut bytes = Zeroizing::new(vec![0; request.encoded_len()?]);
    request.encode(&mut bytes)?;
    stream.write_all(&bytes).await?;
    Ok(())
}
async fn frame(stream: &mut Stream) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    let len = usize::from(u16::from_be_bytes([head[0], head[1]]));
    if !(4..=128).contains(&len) {
        return Err("unexpected model frame size".into());
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    bytes[..4].copy_from_slice(&head);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the actual mock response code"
)]
fn code(bytes: &[u8], expected: u32) -> Result<(), Failure> {
    assert!(matches!(Response::decode(bytes)?,Response::ResultCode{code} if code==expected));
    Ok(())
}
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the actual mock update fields"
)]
fn update(bytes: &[u8], name: Option<&[u8]>, mock: &[u8; 36]) -> Result<(), Failure> {
    match Response::decode(bytes)? {
        Response::Update { name: actual, key } => {
            assert_eq!(actual, name);
            assert_eq!(key.expose_serialized(), mock);
        }
        _ => return Err("expected actual update".into()),
    }
    Ok(())
}
async fn actor(path: PathBuf, mock: &[u8; 36]) -> Result<(), Failure> {
    let mut stream = Stream::connect(path).await?;
    send(&mut stream, Request::Start).await?;
    assert!(matches!(
        Response::decode(&frame(&mut stream).await?)?,
        Response::EndOfList
    ));
    send(
        &mut stream,
        Request::Create {
            name: b"alpha",
            key: SecretKeyView::new(mock)?,
        },
    )
    .await?;
    code(&frame(&mut stream).await?, 0)?;
    update(&frame(&mut stream).await?, Some(b"alpha"), mock)?;
    send(&mut stream, Request::LookupSuffix { name: b"www.alpha" }).await?;
    update(&frame(&mut stream).await?, Some(b"alpha"), mock)?;
    send(
        &mut stream,
        Request::Rename {
            old: b"alpha",
            new: b"beta",
        },
    )
    .await?;
    update(&frame(&mut stream).await?, Some(b"beta"), mock)?;
    code(&frame(&mut stream).await?, 0)?;
    send(&mut stream, Request::Lookup { name: b"alpha" }).await?;
    code(&frame(&mut stream).await?, 200)?;
    send(&mut stream, Request::Delete { name: b"beta" }).await?;
    update(&frame(&mut stream).await?, None, mock)?;
    code(&frame(&mut stream).await?, 0)?;
    send(
        &mut stream,
        Request::Create {
            name: b"gamma",
            key: SecretKeyView::new(mock)?,
        },
    )
    .await?;
    code(&frame(&mut stream).await?, 0)?;
    update(&frame(&mut stream).await?, Some(b"gamma"), mock)?;
    Ok(())
}
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The model asserts original callback and persistence receipts while propagating setup failures"
)]
fn actual_original_mq_durable_mock_inventory_order() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let path = temporary.0.join("ipc");
            let listener = listen(&path)?;
            let listeners = [Listener::Unix(&listener)];
            let directory = temporary.0.join("store");
            let storage = backend::Limits { body_bytes: 1024 };
            let pure = gnunet_identity::Limits {
                egos: 4,
                name_bytes: 64,
                snapshot_bytes: 16384,
            };
            let (core, store) = database::recover(&directory, storage, pure)?.into_parts();
            let generation = store.generation();
            assert_eq!(core.snapshot().egos().len(), 0);
            let mut worker = Worker::start(store)?;
            let mut server = Server::new(
                core,
                &mut worker,
                generation,
                Limits {
                    frame_bytes: 128,
                    output_bytes: 256,
                    io_slice_bytes: 3,
                    snapshot_body_bytes: 1024,
                    ..Limits::default()
                },
                Ports {
                    options: ServiceOptions::default(),
                    unix: UnixAccess {
                        match_uid: cfg!(unix),
                        match_gid: false,
                    },
                    clock: Arc::new(SystemClock),
                },
            )?;
            // Public fixture bytes for the structurally checked wire key.
            let mut mock = [0x42; 36];
            mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
            let mut peer = std::pin::pin!(actor(path, &mock));
            let result = tokio::time::timeout(
                Duration::from_secs(8),
                poll_fn(|cx| {
                    if let Poll::Ready(done) = peer.as_mut().poll(cx) {
                        return Poll::Ready(done);
                    }
                    match server.poll(cx, &listeners, None, &mut |_| {}) {
                        Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                        Poll::Ready(Ok(Progress::Activity)) => {
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                        Poll::Ready(Ok(_)) => Poll::Ready(Err("unexpected model stop".into())),
                        Poll::Pending => Poll::Pending,
                    }
                }),
            )
            .await;
            // Cleanup always runs even if the actor times out or observes a failure.
            let stopped = server.shutdown(|_| {}).await;
            result??;
            assert_eq!(stopped.report.committed, 4);
            assert_eq!(stopped.report.written, 11);
            assert_eq!(stopped.report.submitted, 4);
            assert!(stopped.failure.is_none());
            let joined = stopped.worker.ok_or("missing actual join")?;
            assert_eq!(joined.generation, 5);
            assert!(joined.failure.is_none());
            drop(server);

            let (recovered, store) = database::recover(&directory, storage, pure)?.into_parts();
            assert_eq!(store.generation(), joined.generation);
            let snapshot = recovered.snapshot();
            assert_eq!(snapshot.egos().len(), 1);
            assert_eq!(snapshot.egos()[0].name(), b"gamma");
            assert_eq!(snapshot.egos()[0].key().expose_serialized(), &mock);
            drop(store);

            // Verify the exact original business layout independently of the decoder.
            let (_, loaded) =
                backend::Store::open(backend::Namespace::Identity, &directory, storage)?;
            let body = loaded.into_body();
            let (prefix, key) = body.split_at(b"GIDCORE1\0\0\0\x01\0\x05gamma".len());
            assert_eq!(prefix, b"GIDCORE1\0\0\0\x01\0\x05gamma");
            assert_eq!(key, &mock);
            Ok(())
        })
}

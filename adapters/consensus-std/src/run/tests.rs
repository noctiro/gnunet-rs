//! A JOIN binds the configured local peer to SET; client loss retires both streams.
use super::*;
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::{
    clock::SystemClock,
    connection::Connection,
    framing::{Accounting, Budget, Limits},
};
use gnunet_wire::official::{HEADER_LEN, consensus::JOIN_PREFIX};
use std::{ffi::OsStr, io, pin::pin, sync::Arc};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
type Failure = Box<dyn std::error::Error>;
const LOCAL: [u8; 32] = [9; 32];

fn framed(stream: UnixStream, limits: ServerLimits) -> Result<Framed<()>, Fault> {
    Framed::new(
        Connection::from_unix(stream),
        Limits {
            frame_bytes: limits.frame_bytes,
            ordinary: Budget {
                frames: 1,
                bytes: limits.frame_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: limits.io_slice_bytes,
        },
    )
}

#[test]
fn eof_after_join_retires_set_and_the_configured_roster() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut nonce = [0; 8];
            gnunet_native::entropy::fill(&mut nonce)?;
            let name = format!("gnunet-consensus-{:016x}", u64::from_ne_bytes(nonce));
            let parent = std::env::temp_dir();
            let directory = gnunet_native::filesystem::Directory::open(&parent)?;
            directory.create_private_directory(OsStr::new(&name))?;
            let scratch = Scratch(parent.join(name));
            let path = scratch.0.join("set");
            let upstream = UnixListener::bind(&path)?;
            let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
            let sources =
                Sources::new(LOCAL, EndpointSource::unix_with_clock(path, clock.clone()))?;
            let (service, mut peer) = UnixStream::pair()?;
            let limits = ServerLimits::default();
            let io = framed(service, limits)?;
            let origin = origin(clock.as_ref(), limits, Instant::now())?;
            let request = ClientRequest::Join(Join {
                session: [5; 64],
                start: clock.sample()?.now.as_micros(),
                deadline: origin.overall.expires,
                peers: &[],
            });
            let mut bytes = vec![0; request.encoded_len()?];
            request.encode(&mut bytes)?;
            peer.write_all(&bytes).await?;
            verify_disconnect(io, peer, upstream, sources, limits, origin).await
        })
}

#[test]
fn first_join_lends_the_original_peer_roster() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
            let limits = ServerLimits::default();
            let origin = origin(clock.as_ref(), limits, Instant::now())?;
            let join = Join {
                session: [5; 64],
                start: clock.sample()?.now.as_micros(),
                deadline: origin.overall.expires,
                peers: &[LOCAL],
            };
            let (service, mut peer) = UnixStream::pair()?;
            let mut io = framed(service, limits)?;
            let mut bytes = [0; JOIN_PREFIX + size_of::<[u8; 32]>()];
            ClientRequest::Join(join).encode(&mut bytes)?;
            peer.write_all(&bytes).await?;

            let mut report = SessionReport::default();
            let observed = tokio::time::timeout(
                Duration::from_secs(2),
                read_join(
                    &mut io,
                    &clock,
                    origin.first,
                    limits.partial_input,
                    &Control::new(),
                    &mut report,
                ),
            )
            .await??;
            assert_eq!(observed, join);
            let roster = observed.peers.as_flattened().as_ptr();
            let received = io.frame().ok_or(Fault::NotReady)?;
            assert_eq!(roster, received[JOIN_PREFIX..].as_ptr());
            assert_eq!(report.retired_input_bytes, 0);
            assert!(io.release_frame());
            assert!(io.frame().is_none());
            Ok(())
        })
}

#[test]
fn first_input_rejects_conclude_and_accounts_original_bytes() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
            let limits = ServerLimits::default();
            let bounds = origin(clock.as_ref(), limits, Instant::now())?.first;
            let (service, mut peer) = UnixStream::pair()?;
            let mut io = framed(service, limits)?;
            let mut bytes = [0; HEADER_LEN];
            ClientRequest::Conclude.encode(&mut bytes)?;
            peer.write_all(&bytes).await?;

            let mut report = SessionReport::default();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                read_join(
                    &mut io,
                    &clock,
                    bounds,
                    limits.partial_input,
                    &Control::new(),
                    &mut report,
                ),
            )
            .await?;
            assert!(matches!(result, Err(error) if error.classified() == Fault::Malformed));
            assert_eq!(report.retired_input_bytes, bytes.len());
            assert_eq!(io.frame(), Some(bytes.as_slice()));
            Ok(())
        })
}

async fn verify_disconnect(
    framed: Framed<()>,
    peer: UnixStream,
    upstream: UnixListener,
    sources: Sources,
    limits: ServerLimits,
    origin: Origin,
) -> Result<(), Failure> {
    let wait = Duration::from_secs(2);
    let mut running = pin!(session(
        1,
        framed,
        sources,
        limits,
        origin,
        Rc::new(RefCell::new(Registry::new(1)?)),
        Rc::new(Control::new()),
    ));
    let mut accepting = pin!(upstream.accept());
    let (mut set_peer, _) = tokio::time::timeout(
        wait,
        poll_fn(|cx| {
            if running.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::other("session ended before starting SET")));
            }
            accepting.as_mut().poll(cx)
        }),
    )
    .await??;
    // SET connected using only the local peer configured at startup.
    drop(peer);
    let report = tokio::time::timeout(wait, running).await?;
    if report.primary.as_ref().map(Error::classified) != Some(Fault::Closed)
        || !report.physical_closed
        || report.outcome.is_none()
        || report.local_peer != Some(LOCAL)
        || report.undrained != 0
    {
        return Err("disconnect failed to retire the admitted session".into());
    }
    tokio::time::timeout(wait, async {
        let mut bytes = [0; 256];
        while set_peer.read(&mut bytes).await? != 0 {}
        Ok::<_, io::Error>(())
    })
    .await??;
    Ok(())
}

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}

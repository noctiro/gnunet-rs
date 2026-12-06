//! Real local socket-pair reactor tests, no public network or descriptor stealing.
#![cfg(unix)]
use gnunet_service_runtime::readiness::RegisteredReadiness;
use std::{
    future::poll_fn,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

fn register(socket: UnixStream) -> io::Result<RegisteredReadiness> {
    socket.set_nonblocking(true)?;
    RegisteredReadiness::new(socket.into()).map_err(|failure| failure.error)
}

#[tokio::test(flavor = "current_thread")]
async fn readiness_never_consumes_bytes_and_cached_hints_are_rechecked() -> io::Result<()> {
    let (a, mut b) = UnixStream::pair()?;
    let port = register(a)?;
    b.write_all(b"first")?;
    let ready = poll_fn(|cx| port.poll_ready(cx)).await?;
    assert!(ready.readable);
    let mut bytes = [0; 5];
    assert_eq!(nix::unistd::read(port.as_fd(), &mut bytes)?, 5);
    assert_eq!(&bytes, b"first");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), poll_fn(|cx| port.poll_ready(cx)))
            .await
            .is_err(),
        "cached hint is not fresh level readiness"
    );
    b.write_all(b"next")?;
    assert!(poll_fn(|cx| port.poll_ready(cx)).await?.readable);
    let mut bytes = [0; 4];
    assert_eq!(nix::unistd::read(port.as_fd(), &mut bytes)?, 4);
    assert_eq!(&bytes, b"next");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_pending_wait_retains_the_original_owned_resource() -> io::Result<()> {
    let (a, mut b) = UnixStream::pair()?;
    let port = register(a)?;
    assert!(
        tokio::time::timeout(Duration::from_millis(5), poll_fn(|cx| port.poll_ready(cx)))
            .await
            .is_err()
    );
    b.write_all(b"x")?;
    assert!(poll_fn(|cx| port.poll_ready(cx)).await?.readable);
    let owned = port.into_owned();
    let mut socket = UnixStream::from(owned);
    socket.set_nonblocking(false)?;
    let mut byte = [0];
    socket.read_exact(&mut byte)?;
    assert_eq!(byte, [b'x']);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn real_hangup_is_classified_without_reading_or_claiming_payload() -> io::Result<()> {
    let (a, b) = UnixStream::pair()?;
    let port = register(a)?;
    drop(b);
    let ready = poll_fn(|cx| port.poll_ready(cx)).await?;
    assert!(ready.hangup);
    assert!(!ready.error);
    let mut byte = [0];
    assert_eq!(nix::unistd::read(port.as_fd(), &mut byte)?, 0);
    Ok(())
}

//! Loopback admission and framing for the handler-free ZONEMASTER endpoint.
#![cfg(unix)]

use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{Listener, ServiceOptions},
};
use gnunet_zonemaster_host::{
    Failure,
    service::{Event, Limits, Server},
};
use std::{future::poll_fn, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn next(server: &mut Server, listener: &TcpListener) -> Result<Event, Failure> {
    poll_fn(|cx| server.poll(cx, &[Listener::Tcp(listener)])).await
}

async fn activity(
    server: &mut Server,
    listener: &TcpListener,
    bytes: usize,
) -> Result<(), Failure> {
    for _ in 0..bytes {
        assert!(matches!(next(server, listener).await?, Event::Activity));
    }
    Ok(())
}

async fn exercise(tolerant: bool) -> Result<(), Failure> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut server = Server::new(
        Limits {
            clients: 1,
            frame_bytes: 5,
            io_slice_bytes: 1,
            ..Limits::default()
        },
        ServiceOptions {
            tolerant,
            ..ServiceOptions::default()
        },
        UnixAccess::default(),
    )?;
    for invalid_size in [3, 6] {
        let mut peer = TcpStream::connect(listener.local_addr()?).await?;
        match next(&mut server, &listener).await? {
            Event::Accepted { .. } => {}
            Event::Admission { error, .. } => return Err(error),
            _ => return Err("expected loopback admission".into()),
        }
        peer.write_all(&[0, 5, 0, 99, 42]).await?;
        activity(&mut server, &listener, 4).await?;
        if tolerant {
            activity(&mut server, &listener, 1).await?;
            peer.write_all(&[0, 4, 0, 99]).await?;
            activity(&mut server, &listener, 4).await?;
            peer.write_all(&[0, invalid_size, 0, 99]).await?;
            activity(&mut server, &listener, 3).await?;
        }
        assert!(matches!(next(&mut server, &listener).await?, Event::Closed));
        assert_eq!(peer.read(&mut [0]).await?, 0);
    }
    Ok(())
}

#[test]
fn empty_service_enforces_unknown_frame_policy_and_reuses_capacity() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            for tolerant in [false, true] {
                tokio::time::timeout(Duration::from_secs(5), exercise(tolerant)).await??;
            }
            Ok(())
        })
}

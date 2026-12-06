//! Ordinary loopback socket adapter and pure endpoint checks; no provider runs.
use super::{ApplicationDelivery, Phase, RelayLimits, TcpUpstream, same_endpoint};
use std::{
    future::poll_fn,
    io,
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    task::Poll,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    runtime::Builder,
};

#[test]
fn a_coalesced_application_read_resumes_in_bounded_upstream_windows() {
    let mut delivery = ApplicationDelivery {
        bytes: b"abcdefg".to_vec().into(),
        written: 0,
        until: tokio::time::Instant::now() + Duration::from_secs(1),
    };
    for (expected, written) in [(b"abc", 1), (b"bcd", 3), (b"efg", 3)] {
        assert!(
            delivery
                .poll_write(3, |bytes| {
                    assert_eq!(bytes, expected);
                    Poll::Pending
                })
                .is_pending()
        );
        assert!(matches!(
            delivery.poll_write(3, |bytes| {
                assert_eq!(bytes, expected);
                Poll::Ready(Ok(written))
            }),
            Poll::Ready(Ok(count)) if count == written
        ));
    }
    assert!(delivery.is_drained());
}

#[test]
fn short_idle_timeout_starts_only_after_opening_finishes() {
    let limits = RelayLimits {
        idle_timeout: Duration::from_secs(1),
        open_timeout: Duration::from_secs(10),
        ..RelayLimits::default()
    };
    let start = tokio::time::Instant::now();
    let opening = Phase::opening(start, limits);
    let connected = start + Duration::from_secs(5);
    assert_eq!(opening.deadline(), start + limits.open_timeout);
    assert_eq!(
        Phase::transferring(connected, limits).deadline(),
        connected + limits.idle_timeout
    );
}

#[test]
fn endpoint_matching_keeps_the_original_zone_and_ignores_flow_labels() {
    let address = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 53);
    let original = SocketAddr::V6(SocketAddrV6::new(address, 53, 1, 7));
    assert!(same_endpoint(
        original,
        SocketAddr::V6(SocketAddrV6::new(address, 53, 2, 7))
    ));
    assert!(!same_endpoint(
        original,
        SocketAddr::V6(SocketAddrV6::new(address, 53, 1, 8))
    ));
    assert!(!same_endpoint(
        original,
        SocketAddr::V6(SocketAddrV6::new(address, 53, 1, 0))
    ));
    assert!(!same_endpoint(
        original,
        SocketAddr::V6(SocketAddrV6::new(address, 54, 1, 7))
    ));
    assert!(
        RelayLimits {
            buffer_bytes: 0,
            ..RelayLimits::default()
        }
        .validate(Instant::now())
        .is_err()
    );
}

#[test]
fn socket_upstream_keeps_bytes_after_write_half_close_and_canceled_read_wait() -> io::Result<()> {
    const MAXIMUM: usize = 3;
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let socket = TcpStream::connect(listener.local_addr()?).await?;
            let (mut peer, _) = listener.accept().await?;
            let mut upstream = TcpUpstream::socket(socket);
            assert!(upstream.site_local_tcp_route().is_none());
            let query = [0, 5, 0x12, 0x34, 0, 0xff, 0, 0, 2, 0xab, 0xcd];
            let mut written = 0;
            while written < query.len() {
                let count = poll_fn(|cx| upstream.poll_write(cx, &query[written..])).await?;
                assert!(count > 0);
                written += count;
            }
            poll_fn(|cx| upstream.poll_shutdown(cx)).await?;
            let mut accepted = Vec::new();
            peer.read_to_end(&mut accepted).await?;
            assert_eq!(accepted, query);

            let mut read_wait =
                Box::pin(poll_fn(|cx| upstream.poll_chunk(cx, MAXIMUM, |_| Ok(()))));
            assert!(
                std::future::Future::poll(
                    read_wait.as_mut(),
                    &mut std::task::Context::from_waker(std::task::Waker::noop())
                )
                .is_pending()
            );
            drop(read_wait);
            let response = [0, 4, 0x12, 0x34, 0x80, 0, 0, 1, 0xff];
            peer.write_all(&response).await?;
            peer.shutdown().await?;
            let mut received = Vec::new();
            loop {
                let has_data = poll_fn(|cx| {
                    upstream.poll_chunk(cx, MAXIMUM, |chunk| {
                        assert!(chunk.len() <= MAXIMUM, "received an oversized TCP chunk");
                        received.extend_from_slice(chunk);
                        Ok(!chunk.is_empty())
                    })
                })
                .await?;
                if !has_data {
                    break;
                }
            }
            assert_eq!(received, response);
            upstream.close();
            assert!(poll_fn(|cx| upstream.poll_retirement(cx)).await.is_none());
            Ok(())
        })
}

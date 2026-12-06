use super::*;
use crate::{
    GnNode, GnNodeSnapshot, INVALID, OK, gnunet_node_listeners, gnunet_node_snapshot,
    readiness::Transport,
    tests::{SENTINEL, listener_inventory},
};
use std::{
    net::{Ipv6Addr, SocketAddrV6},
    num::NonZeroU16,
};

#[test]
#[expect(
    unsafe_code,
    reason = "The fixture lends its live node and writable output slots"
)]
fn first_readiness_copies_every_listener_through_retirement() -> Result<(), Box<dyn Error>> {
    let (stop, mut stopped) = oneshot::channel();
    let (network_change, _changes) = network_changes();
    let node = GnNode(Node {
        state: Arc::new(Mutex::new(State {
            lifecycle: Lifecycle::Starting,
            stop: Some(stop),
            network_change,
        })),
        thread: None,
    });
    let mut untouched = [SENTINEL; 1];
    // SAFETY: both the original handle and output slot stay live.
    let before = unsafe { gnunet_node_listeners(&node, untouched.as_mut_ptr(), untouched.len()) };
    assert_eq!(before, INVALID);
    assert_eq!(untouched, [SENTINEL]);

    let scoped = "fe80::42".parse::<Ipv6Addr>()?;
    let original = Ready {
        peer: [42; 32],
        tcp_addresses: vec!["127.0.0.1:1002".parse()?, "127.0.0.1:1003".parse()?],
        udp_addresses: vec![SocketAddrV6::new(scoped, 2001, 0x13_57_9b_df, 7).into()],
        quic_addresses: vec![],
        http3_addresses: vec!["[::1]:3001".parse()?],
        unix_mtu: NonZeroU16::new(4096),
        vpn_ready: false,
    };
    lock(&node.0.state).ready(
        &original,
        EndpointSource::unix("unused-test-endpoint".into()),
    );

    let snapshot = || {
        let mut out = GnNodeSnapshot::default();
        // SAFETY: both the original handle and output slot stay live.
        assert_eq!(unsafe { gnunet_node_snapshot(&node, &mut out) }, OK);
        out
    };
    let ready = snapshot();
    assert_eq!(
        (ready.phase, ready.has_ready, ready.peer),
        (Phase::Ready as u32, 1, [42; 32])
    );
    assert_eq!((ready.listener_count, ready.unix_mtu), (4, 4096));
    // SAFETY: lending one slot is valid but insufficient for this ready inventory.
    let short = unsafe { gnunet_node_listeners(&node, untouched.as_mut_ptr(), untouched.len()) };
    assert_eq!(short, INVALID);
    assert_eq!(untouched, [SENTINEL]);

    let mut rows = [SENTINEL; 5];
    // SAFETY: the independent output has room for the full inventory plus one slot.
    let copied = unsafe { gnunet_node_listeners(&node, rows.as_mut_ptr(), rows.len()) };
    assert_eq!(copied, OK);
    assert_eq!(rows[4], SENTINEL);
    assert_eq!(rows[0].port, 1002);
    assert_eq!(rows[1].port, 1003);
    assert_eq!(rows[0].transport, Transport::Tcp as u8);
    assert_eq!(rows[1].family, 4);
    assert_eq!(rows[2].transport, Transport::Udp as u8);
    assert_eq!(rows[2].family, 6);
    assert_eq!((rows[2].scope_id, rows[2].flow_info), (7, 0x13_57_9b_df));
    assert_eq!(rows[2].address, scoped.octets());
    assert_eq!(rows[3].transport, Transport::Http3 as u8);

    node.stop();
    assert_eq!(snapshot().phase, Phase::Stopping as u32);
    assert!(stopped.try_recv().is_ok());
    drop(lock(&node.0.state).finish(Err("cleanup error".into())));
    let failed = snapshot();
    assert_eq!((failed.phase, failed.has_ready), (Phase::Failed as u32, 1));
    assert_eq!(node.error(), "cleanup error");
    assert_eq!(listener_inventory(&node, failed.listener_count)?, rows[..4]);
    Ok(())
}

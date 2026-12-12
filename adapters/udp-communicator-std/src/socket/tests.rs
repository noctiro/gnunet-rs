use super::{DatagramSocket, Receipt, SocketPolicy};
use gnunet_types::{Entropy, Error};
use gnunet_udp_communicator_core::{
    Identity,
    send::{Policy, Sender},
};
use std::{net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

type TestError = Box<dyn std::error::Error>;

struct Random;
impl Entropy for Random {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(output).map_err(|_| Error::Entropy)
    }
}

#[tokio::test(flavor = "current_thread")]
async fn only_a_whole_send_recycles_the_original_packet() -> Result<(), TestError> {
    let mut socket = DatagramSocket::bind("127.0.0.1:0".parse()?, SocketPolicy::default())?;
    let receiver = UdpSocket::bind("127.0.0.1:0").await?;
    let target = receiver.local_addr()?;
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let mut sender = Sender::new(
        local.peer(),
        remote.peer(),
        socket.layout(),
        Policy::default(),
        100,
    )?;
    let payload = [0, 4, 0, 1];
    let first = sender.initial(&local, &payload, 1, 100, &mut Random)?;
    let address = first.bytes().as_ptr();
    socket.queue(target, first).map_err(|error| error.reason)?;
    assert!(matches!(socket.take_send_buffer(), Err(Error::WouldBlock)));
    let (_, cancelled) = socket.cancel_send().ok_or(Error::NotReady)?;
    assert_eq!(socket.take_send_buffer()?.retained_bytes(), 0);
    assert_eq!(cancelled.bytes().as_ptr(), address);
    socket
        .queue(target, cancelled)
        .map_err(|error| error.reason)?;
    let sent = timeout(Duration::from_secs(2), socket.send()).await??;
    assert!(socket.cancel_send().is_none());
    let mut buffer = socket.take_send_buffer()?;
    assert_eq!(buffer.retained_bytes(), sent.bytes);
    let second = sender.initial_reusing(&local, &payload, 2, 101, &mut Random, &mut buffer)?;
    assert_eq!(second.bytes().as_ptr(), address);
    socket.queue(target, second).map_err(|error| error.reason)?;
    timeout(Duration::from_secs(2), socket.send()).await??;
    socket.retire_packets();
    assert_eq!(socket.take_send_buffer()?.retained_bytes(), 0);
    socket.close();
    assert!(matches!(socket.take_send_buffer(), Err(Error::Stale)));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn native_queue_resolves_only_link_local_unicast_using_the_original_bind()
-> Result<(), TestError> {
    let mut socket = DatagramSocket::bind("[::]:0".parse()?, SocketPolicy::default())?;
    let local = Identity::from_seed([3; 32]);
    let remote = Identity::from_seed([5; 32]);
    let mut sender = Sender::new(
        local.peer(),
        remote.peer(),
        socket.layout(),
        Policy::default(),
        100,
    )?;
    let packet = sender.initial(&local, &[0, 4, 0, 1], 1, 100, &mut Random)?;
    let allocation = packet.bytes().as_ptr();
    let label = "[fe80::1]:2086".parse()?;
    let scoped = "[fe80::1%7]:2086".parse()?;

    assert!(socket.peer_target(label).is_err());
    assert!(socket.peer_target("127.0.0.1:2086".parse()?).is_err());
    let Err(refused) = socket.queue(label, packet) else {
        return Err("wildcard bind chose a peer zone".into());
    };
    assert_eq!(refused.reason, Error::InvalidInput);
    assert_eq!(refused.value.bytes().as_ptr(), allocation);
    socket.queue(scoped, refused.value).map_err(|r| r.reason)?;
    let (pending, mut packet) = socket.cancel_send().ok_or(Error::Stale)?;
    assert_eq!(pending, scoped);

    let route = socket.peer_target(scoped)?;
    let mut other = DatagramSocket::bind("[::]:0".parse()?, SocketPolicy::default())?;
    let Err(refused) = other.queue_peer(route, packet, None) else {
        return Err("a different socket accepted the original peer route".into());
    };
    assert_eq!(refused.reason, Error::Stale);
    assert_eq!(refused.value.bytes().as_ptr(), allocation);
    socket
        .queue_peer(route, refused.value, None)
        .map_err(|r| r.reason)?;
    let (pending, original) = socket.cancel_send().ok_or(Error::Stale)?;
    assert_eq!(pending, scoped);
    packet = original;

    // Keep the native socket but supply explicit bind metadata; no LAN
    // interface is needed because these cases only exercise admission.
    socket = socket.with_fixture_bind("[fe80::2%7]:2086".parse()?);
    assert_eq!(socket.peer_target(label)?.address(), scoped);
    for (target, expected) in [
        (label, scoped),
        (scoped, scoped),
        ("[::1]:2086".parse()?, "[::1]:2086".parse()?),
        ("[ff02::1%8]:2086".parse()?, "[ff02::1%8]:2086".parse()?),
    ] {
        socket.queue(target, packet).map_err(|r| r.reason)?;
        let (actual, original) = socket.cancel_send().ok_or(Error::Stale)?;
        assert_eq!(actual, expected);
        assert_eq!(original.bytes().as_ptr(), allocation);
        packet = original;
    }
    let conflict = "[fe80::1%8]:2086".parse()?;
    assert!(socket.peer_target(conflict).is_err());
    let SocketAddr::V6(mut flow) = scoped else {
        return Err(Error::Malformed.into());
    };
    flow.set_flowinfo(1);
    let link_with_flow = flow.into();
    assert!(socket.peer_target(link_with_flow).is_err());
    let SocketAddr::V6(mut flow) = "[2001:db8::1]:2086".parse()? else {
        return Err(Error::Malformed.into());
    };
    flow.set_flowinfo(1);
    assert!(socket.peer_target(flow.into()).is_err());
    for invalid in [conflict, link_with_flow, "[fe80::1%7]:0".parse()?] {
        let Err(refused) = socket.queue(invalid, packet) else {
            return Err("invalid link-local target reached the send slot".into());
        };
        assert_eq!(refused.reason, Error::InvalidInput);
        assert_eq!(refused.value.bytes().as_ptr(), allocation);
        packet = refused.value;
    }
    assert!(!socket.has_pending_send());
    Ok(())
}

async fn receive(
    sender: &UdpSocket,
    socket: &mut DatagramSocket,
    payload: &[u8],
) -> Result<Receipt, TestError> {
    sender.send_to(payload, socket.local_address()).await?;
    let receipt = timeout(Duration::from_secs(2), socket.receive()).await??;
    if receipt.address() != sender.local_addr()? || socket.bytes(receipt)? != payload {
        return Err("receipt lost its original sender or payload".into());
    }
    Ok(receipt)
}

#[tokio::test(flavor = "current_thread")]
async fn scan_socket_reuses_a_retired_buffer_without_rebinding_live_receipts()
-> Result<(), TestError> {
    let sender = UdpSocket::bind("127.0.0.1:0").await?;
    let mut first = DatagramSocket::bind("127.0.0.1:0".parse()?, SocketPolicy::default())?;
    let mut selected = DatagramSocket::adopt_scan(UdpSocket::bind("127.0.0.1:0").await?, &first)?;
    let held = receive(&sender, &mut first, b"first").await?;
    let old = receive(&sender, &mut selected, b"scan").await?;
    assert_eq!(first.consume(old), Err(Error::Stale));
    assert_eq!(selected.bytes(held), Err(Error::Stale));
    let storage = selected.bytes(old)?.as_ptr().addr();
    selected.close();
    assert_eq!(selected.bytes(old), Err(Error::Stale));

    let mut replacement =
        DatagramSocket::adopt_scan(UdpSocket::bind("127.0.0.1:0").await?, &first)?;
    let current = receive(&sender, &mut replacement, b"next").await?;
    assert_eq!(replacement.bytes(current)?.as_ptr().addr(), storage);
    assert_eq!(replacement.consume(old), Err(Error::Stale));
    assert_eq!(
        timeout(Duration::from_secs(2), first.receive()).await??,
        held
    );
    assert_eq!(first.bytes(held)?, b"first");
    first.consume(held)?;
    replacement.consume(current)?;
    Ok(())
}

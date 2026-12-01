use super::*;
use crate::coordinator::Action;
use gnunet_cadet::client as mq;
use gnunet_types::{AbsoluteTime, MonoInstant};
use tokio::time::Instant;

fn channel<'id>(
    owner: &mut mq::Client<'id, '_>,
    peer: [u8; 32],
    port: [u8; 64],
) -> Result<cadet::Channel<'id>, Error> {
    let mut frame = [0; 128];
    let (channel, prepared) = owner.prepare_channel(peer, port, &mut frame)?;
    owner.exposed(prepared.transmit())?;
    owner.written(prepared.transmit())?;
    Ok(channel)
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assertions distinguish ownership, capacity and compaction failures"
)]
fn a_pending_open_follows_its_original_flow_after_compaction() -> Result<(), Error> {
    let mut domain = core::Instance::new();
    let mut clients = [core::ClientSlot::new()];
    let mut requests = [core::RequestSlot::new()];
    let mut leases = [core::LeaseSlot::new()];
    let mut leases_order = [0; 1];
    let mut flows = [core::FlowSlot::new(); 4];
    let mut flows_order = [0; 4];
    let mut slabs = [[0; 1284]; 4];
    let mut packets = slabs.each_mut().map(|slab| core::PacketSlot::new(slab));
    let mut engine = core::Engine::new(
        &mut domain,
        core::Storage {
            clients: &mut clients,
            requests: core::RequestStorage::fixed(&mut requests)?,
            leases: gnunet_vpn::IndexedStorage::new(&mut leases, &mut leases_order)?,
            flows: gnunet_vpn::IndexedStorage::new(&mut flows, &mut flows_order)?,
            packets: &mut packets,
        },
        core::Limits {
            ipv4: Some(core::Prefix {
                network: core::Address::V4([192, 0, 2, 0]),
                bits: 29,
                interface: core::Address::V4([192, 0, 2, 1]),
            }),
            packet_bytes: 1280,
            ..Default::default()
        },
    )?;
    let tun = engine.attach_tun()?;
    let route = engine.routing_request(tun)?.routing;
    engine.routing_queued(route)?;
    engine.route_applied(route)?;

    let now = AbsoluteTime::from_micros(1);
    let (reservation, destination) = engine.reserve_internet(
        None,
        core::Address::V4([203, 0, 113, 7]),
        now,
        AbsoluteTime::from_micros(100),
    )?;
    engine.arm_reservations(reservation, now)?;
    engine.settle_reservations(reservation, core::ReservationOutcome::Submitted)?;
    let [first, retired, moving, extra] = [4000u16, 4001, 4002, 4003].map(|port| {
        let mut udp = [0; 8];
        udp[..2].copy_from_slice(&port.to_be_bytes());
        udp[2..4].copy_from_slice(&443u16.to_be_bytes());
        let mut raw = [0; 28];
        let length = core::packet::build(
            core::Address::V4([198, 51, 100, 12]),
            destination,
            core::packet::UDP,
            &udp,
            &mut raw,
        )?;
        engine.forward_tun(tun, &raw[..length], now, MonoInstant(1))
    });
    let (first, retired, moving, extra) = (first?, retired?, moving?, extra?);

    let mut links = Links::new(Limits {
        flows: 3,
        ..Limits::default()
    });
    for flow in [first.flow, retired.flow, moving.flow] {
        links.insert(flow)?;
    }
    assert_eq!(
        links.insert(extra.flow),
        Err(Error::Capacity),
        "live flow limit"
    );
    let discovery = engine.discovery_request(moving.flow)?.discovery;
    engine.discovery_queued(discovery)?;
    engine.select_exit(discovery, [9; 32])?;
    engine.retire_discovery(discovery)?;
    let open = engine.open_request(moving.flow)?;

    let mut domain = mq::Instance::new();
    let mut slots = [mq::ChannelSlot::new()];
    let mut owner = mq::Client::new(&mut domain, &mut [], &mut slots, Default::default())?;
    owner.connected()?;
    let channel = channel(&mut owner, open.peer, open.port)?;
    let index = links.flow_index(moving.flow).ok_or(Error::NotFound)?;
    links.reserve_open()?;
    links.attach(
        index,
        channel,
        open.open,
        PeerRoute {
            identity: open.peer,
            af: core::AfProfile::LINUX,
        },
    )?;
    engine.open_queued(open.open)?;
    let pending = Action::Open(moving.flow);

    let first_index = links.flow_index(first.flow).ok_or(Error::StaleGeneration)?;
    let retired_index = links
        .flow_index(retired.flow)
        .ok_or(Error::StaleGeneration)?;
    links.schedule(first_index, Work::Transmit);
    links.schedule(index, Work::Transmit);
    links.schedule(retired_index, Work::Review);
    engine.close_flow(retired.flow, Error::Closed)?;
    engine.release_buffer(retired.buffer)?;
    engine.retire_flow(retired.flow)?;
    links.remove(links.flow_index(retired.flow).ok_or(Error::NotFound)?)?;

    let flow = pending.flow().ok_or(Error::StaleGeneration)?;
    let moved_to = links.flow_index(flow).ok_or(Error::NotFound)?;
    assert_ne!(
        index, moved_to,
        "retiring the middle flow must move the pending open"
    );
    assert_eq!(links.channel_index(channel), Some(moved_to));
    assert!(links.get(retired.flow).is_none());
    assert_eq!(links.take_work(Work::Review), None);
    assert_eq!(links.take_work(Work::Transmit), Some(first_index));
    assert_eq!(links.take_work(Work::Transmit), Some(moved_to));
    assert_eq!(links.take_work(Work::Transmit), None);
    let expired = Instant::now() + Limits::default().cadet_send_timeout;
    assert_eq!(links.expired_open(expired)?, Some(moved_to));
    let attachment = links
        .get(flow)
        .and_then(Link::attachment)
        .ok_or(Error::NotFound)?;
    assert!(
        matches!(attachment.state, AttachmentState::Opening { open: origin, .. } if origin == open.open)
    );

    let mut other_domain = mq::Instance::new();
    let mut other_slots = [mq::ChannelSlot::new()];
    let mut other = mq::Client::new(
        &mut other_domain,
        &mut [],
        &mut other_slots,
        Default::default(),
    )?;
    other.connected()?;
    let foreign = self::channel(&mut other, open.peer, open.port)?;
    assert_eq!(
        channel.value(),
        foreign.value(),
        "fixture must exercise a serial collision"
    );
    assert!(
        links.channel_index(foreign).is_none(),
        "same serial is not the same channel"
    );

    links.insert(extra.flow)?;
    assert_eq!(links.channel_index(channel), Some(moved_to));
    let _attachment = links.detach(moved_to)?.ok_or(Error::NotFound)?;
    assert_eq!(links.expired_open(expired)?, None);
    assert!(
        links.channel_index(channel).is_none(),
        "retired channel must not route input"
    );
    Ok(())
}

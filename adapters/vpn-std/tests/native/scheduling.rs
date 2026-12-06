use super::*;
use gnunet_cadet_host as cadet;
use gnunet_vpn::{AfProfile, IndexedStorage, PeerMessage, PeerProfiles, Prefix, RouteAction};
use gnunet_vpn_host::coordinator::{
    self, Coordinator, Device, Parts,
    application::{self, Command, Controller},
    provider::{PacketCompletion, PacketOutcome, RouteCompletion, RouteOutcome},
};
use gnunet_wire::ip as packet;
use gnunet_wire::official::cadet::{Request as CadetRequest, Response as CadetResponse};
use std::{num::NonZeroU16, os::unix::fs::DirBuilderExt, path::PathBuf};
use tokio::net::{UnixListener as CadetListener, UnixStream as CadetStream};

type Failure = Box<dyn StdError>;

struct SocketDir(PathBuf);
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

async fn command(controller: &Controller) -> Command {
    loop {
        if let Some(command) = controller.next(Duration::ZERO) {
            return command;
        }
        tokio::task::yield_now().await;
    }
}

async fn read_cadet(stream: &mut CadetStream, bytes: &mut [u8]) -> Result<usize, Failure> {
    stream.read_exact(&mut bytes[..4]).await?;
    let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if !(4..=bytes.len()).contains(&len) {
        return Err("invalid CADET IPC frame".into());
    }
    stream.read_exact(&mut bytes[4..len]).await?;
    Ok(len)
}

async fn signal(stream: &mut CadetStream, message: CadetResponse<'_>) -> Result<(), Failure> {
    let mut bytes = [0; 256];
    let len = message.encode(&mut bytes)?;
    stream.write_all(&bytes[..len]).await?;
    Ok(())
}

async fn create(stream: &mut CadetStream) -> Result<u32, Failure> {
    let mut bytes = [0; 256];
    let len = read_cadet(stream, &mut bytes).await?;
    match CadetRequest::decode(&bytes[..len])? {
        CadetRequest::ChannelCreate { channel, .. } => Ok(channel),
        _ => Err("expected the next flow's CREATE".into()),
    }
}

async fn data(stream: &mut CadetStream, expected: u32, payload: &[u8]) -> Result<(), Failure> {
    let mut bytes = [0; 256];
    let len = read_cadet(stream, &mut bytes).await?;
    if let CadetRequest::Data {
        channel, messages, ..
    } = CadetRequest::decode(&bytes[..len])?
        && channel == expected
        && matches!(PeerMessage::decode(messages)?, PeerMessage::UdpService { payload: sent, .. } if sent == payload)
    {
        Ok(())
    } else {
        Err("expected DATA from the original flow".into())
    }
}

fn ingress(
    controller: &Controller,
    address: Address,
    port: u16,
    payload: u8,
) -> Result<(), Failure> {
    let mut udp = [0; 9];
    udp[..2].copy_from_slice(&port.to_be_bytes());
    udp[2..4].copy_from_slice(&53u16.to_be_bytes());
    udp[8] = payload;
    let mut bytes = [0; 64];
    let len = packet::build(
        Address::V4([198, 51, 100, 12]),
        address,
        packet::UDP,
        &udp,
        &mut bytes,
    )?;
    controller.receive(&bytes[..len])?;
    Ok(())
}

async fn exchange(
    controller: &Controller,
    vpn_path: &std::path::Path,
    cadet: &CadetListener,
) -> Result<(), Failure> {
    let (mut peer, _) = cadet.accept().await?;
    let Command::Route(route) = command(controller).await else {
        return Err("missing route installation".into());
    };
    assert_eq!(route.action, RouteAction::Install);
    controller.complete_route(RouteCompletion {
        id: route.id,
        outcome: RouteOutcome::Installed,
    })?;
    let mut client = UnixStream::connect(vpn_path).await?;
    let request = WireRequest::Service {
        reserved: 0,
        expires: 10_000_000,
        protocol: u32::from(packet::UDP),
        result_af: 0,
        peer: [8; 32],
        service: [3; 64],
        request_id: [1; 8],
    };
    let mut frame = [0; 256];
    let len = request.encode(&mut frame)?;
    client.write_all(&frame[..len]).await?;
    let address = response(&mut client)
        .await?
        .address
        .ok_or("missing named service lease")?;

    ingress(controller, address, 4000, 0)?;
    let slow = create(&mut peer).await?;
    ingress(controller, address, 4001, 1)?;
    let first = create(&mut peer).await?;
    signal(&mut peer, CadetResponse::Ack { channel: first }).await?;
    data(&mut peer, first, &[1]).await?;

    ingress(controller, address, 4001, 2)?;
    ingress(controller, address, 4002, 3)?;
    let moving = create(&mut peer).await?;
    assert_ne!(moving, slow);
    assert_ne!(moving, first);
    signal(&mut peer, CadetResponse::Ack { channel: moving }).await?;
    data(&mut peer, moving, &[3]).await?;

    let mut reply = [0; 64];
    let len = PeerMessage::UdpReply {
        source: 0,
        destination: 0,
        payload: b"reply",
    }
    .encode(&mut reply)?;
    signal(
        &mut peer,
        CadetResponse::Data {
            channel: moving,
            priority: 0,
            messages: &reply[..len],
        },
    )
    .await?;
    let Command::Write(write) = command(controller).await else {
        return Err("missing actual packet submission".into());
    };
    let parsed = packet::Packet::parse(write.bytes())?;
    assert_eq!(parsed.ports()?, (53, 4002));
    assert_eq!(&parsed.segment()[8..], b"reply");
    // A different send must be able to complete before the held input earns credit.
    signal(&mut peer, CadetResponse::Ack { channel: first }).await?;
    data(&mut peer, first, &[2]).await?;
    controller.complete_write(PacketCompletion {
        id: write.request().id,
        outcome: PacketOutcome::Written {
            bytes: write.bytes().len(),
        },
    })?;
    let len = read_cadet(&mut peer, &mut frame).await?;
    assert_eq!(
        CadetRequest::decode(&frame[..len])?,
        CadetRequest::Ack { channel: moving }
    );

    // The timed-out first row retires and moves the last row while its packet waits for credit.
    ingress(controller, address, 4002, 4)?;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::time::resume();
    let len = read_cadet(&mut peer, &mut frame).await?;
    assert_eq!(
        CadetRequest::decode(&frame[..len])?,
        CadetRequest::ChannelDestroy { channel: slow }
    );
    signal(&mut peer, CadetResponse::Ack { channel: slow }).await?;
    signal(&mut peer, CadetResponse::Ack { channel: moving }).await?;
    data(&mut peer, moving, &[4]).await?;
    Ok(())
}

#[test]
fn stalled_channels_and_packet_receipts_keep_their_original_flows() -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path =
            std::env::temp_dir().join(format!("gvpn-sched-{}-{nonce:x}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        let path = SocketDir(path);
        let vpn_path = path.0.join("v");
        let cadet_path = path.0.join("c");
        let vpn_listener = UnixListener::bind(&vpn_path)?;
        let listeners = [Listener::Unix(&vpn_listener)];
        let cadet_listener = CadetListener::bind(&cadet_path)?;
        let clock = Arc::new(Clock {
            fail: AtomicBool::new(false),
        });
        let mut domain = Instance::new();
        let mut clients = [ClientSlot::new()];
        let mut leases = [LeaseSlot::new()];
        let mut lease_order = [0; 1];
        let mut flows = [FlowSlot::new(); 3];
        let mut flow_order = [0; 3];
        let mut slabs = [[0; 1284]; 4];
        let mut packets = slabs.each_mut().map(|slab| PacketSlot::new(slab));
        let engine = Engine::new(
            &mut domain,
            Storage {
                clients: &mut clients,
                requests: gnunet_vpn::RequestStorage::growing(1)?,
                leases: IndexedStorage::new(&mut leases, &mut lease_order)?,
                flows: IndexedStorage::new(&mut flows, &mut flow_order)?,
                packets: &mut packets,
            },
            CoreLimits {
                ipv4: Some(Prefix {
                    network: Address::V4([192, 0, 2, 0]),
                    bits: 24,
                    interface: Address::V4([192, 0, 2, 1]),
                }),
                packet_bytes: 1280,
                ..CoreLimits::default()
            },
        )?;
        let server = Server::new(
            engine,
            clock.clone(),
            Limits {
                clients: 1,
                ..Limits::default()
            },
            ServiceOptions::default(),
            UnixAccess::default(),
        )?;
        let mut cadet_domain = cadet::Instance::new();
        let mut channels = [cadet::ChannelSlot::new(); 3];
        let cadet = cadet::Client::new(
            &mut cadet_domain,
            cadet::EndpointSource::unix_with_clock(cadet_path, clock),
            &mut [],
            &mut channels,
            cadet::Limits::default(),
        )?;
        let profiles = PeerProfiles::new(AfProfile::native(), [])?;
        let (controller, provider) = application::channel(
            NonZeroU16::try_from(1280)?,
            NonZeroU16::new(2).ok_or("two ingress slots")?,
        )?;
        let device = Device::from_provider(provider)?;
        let mut vpn = Coordinator::new(
            Parts {
                server,
                cadet,
                device,
            },
            &[],
            &profiles,
            coordinator::Limits {
                flows: 3,
                cadet_send_timeout: Duration::from_secs(4),
                ..coordinator::Limits::default()
            },
        )
        .map_err(|failure| failure.error)?;
        let actor = exchange(&controller, &vpn_path, &cadet_listener);
        let mut actor = std::pin::pin!(actor);
        tokio::time::timeout(
            Duration::from_secs(20),
            poll_fn(|cx| {
                if let Poll::Ready(result) = actor.as_mut().poll(cx) {
                    return Poll::Ready(result);
                }
                match vpn.poll(cx, &listeners, None, &mut |_| {}) {
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                    Poll::Ready(Ok(coordinator::Progress::Activity)) | Poll::Pending => {
                        Poll::Pending
                    }
                    Poll::Ready(Ok(_)) => Poll::Ready(Err("unexpected coordinator stop".into())),
                }
            }),
        )
        .await??;
        assert_eq!(vpn.debt().flows, 2);
        assert_eq!(vpn.debt().buffers, 0);
        assert_eq!(vpn.report().tun_written, 1);
        assert_eq!(vpn.report().peer_written, 4);
        Ok(())
    })
}

//! Native frame storage through CORE and communicator handoff.

use super::{ClientId, Engine, Framed, Output, PeerId, Server, Signer, Step, Times, dv_bridge};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_service_runtime::framing::ReadStep;
use gnunet_transport::{
    CORE_SEND_HEADROOM, Limits,
    dv::{BOX_PREFIX, BoxHeader},
    p2p::{Challenge, Reliable, Validation, acknowledgements},
};
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    Frame, FrameInput, MAX_MESSAGE_SIZE, MessageHeader, MessageType,
    communicator::{
        Characteristics, INCOMING_PREFIX, MAX_INCOMING, Queue, Request, Response, SEND_PREFIX,
    },
    message_type as mt,
};
use std::{future::poll_fn, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::Instant,
};

const CORE_PREFIX: usize = SEND_PREFIX - CORE_SEND_HEADROOM;
const NOW: Times = Times::shared_coordinate(100);
const ADDRESS_VALIDITY: u64 = 1_000_000_000;

struct Key(EddsaPrivateKey);
impl Signer for Key {
    fn identity(&self) -> PeerId {
        PeerId(*self.0.public_key().as_bytes())
    }
    fn sign_validation(&mut self, bytes: &[u8; 48]) -> Result<[u8; 64], Error> {
        Ok(*self.0.sign(35, bytes)?.as_bytes())
    }
}

struct EntropyFixture;
impl Entropy for EntropyFixture {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(7);
        Ok(())
    }
}

fn receive_request(
    engine: &mut Engine,
    owner: &ClientId,
    request: Request<'_>,
    signer: &mut Key,
    entropy: &mut EntropyFixture,
) -> Result<(), Error> {
    engine.receive_at(owner, &encode(request)?, NOW, signer, entropy)?;
    Ok(())
}

fn encode(request: Request<'_>) -> Result<Vec<u8>, Error> {
    let mut frame = vec![0; request.encoded_len()?];
    request.encode(&mut frame)?;
    Ok(frame)
}

fn incoming(peer: PeerId, message: &[u8], token: Option<[u8; 8]>) -> Request<'_> {
    Request::Incoming {
        flow_control: token.is_some(),
        flow_id: token.unwrap_or_default(),
        validity: ADDRESS_VALIDITY,
        peer: peer.0,
        neighbour: peer.0,
        message,
    }
}

fn core_request(
    kind: MessageType,
    argument: u32,
    peer: [u8; 32],
) -> Result<[u8; CORE_PREFIX], Error> {
    let mut frame = [0; CORE_PREFIX];
    MessageHeader::from_total_size(kind, frame.len())?.encode(&mut frame)?;
    frame[4..8].copy_from_slice(&argument.to_be_bytes());
    frame[8..].copy_from_slice(&peer);
    Ok(frame)
}

fn register_core(
    engine: &mut Engine,
    core: &ClientId,
    signer: &mut Key,
    entropy: &mut EntropyFixture,
) -> Result<(), Error> {
    let start = core_request(mt::TRANSPORT_START, 2, [0; 32])?;
    engine.receive_at(core, &start, NOW, signer, entropy)?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dv_retirement_leaves_core_native_until_identity_withdrawal()
-> Result<(), Box<dyn std::error::Error>> {
    struct IgnoreAddresses;
    impl super::AddressStore for IgnoreAddresses {
        fn cache_address(&mut self, _: super::AddressWrite) {}
    }

    let mut local = Key(EddsaPrivateKey::from_seed([3; 32]));
    let mut server = Server::new(Engine::new(local.identity(), Limits::default())?, 1, 65535)?;
    let (native, mut remote) = crate::test_support::pair().await?;
    let core = server.admit(native)?;
    let slot = server.clients.slot_of(&core).ok_or(Error::Stale)?;
    let mut entropy = EntropyFixture;
    register_core(&mut server.engine, &core, &mut local, &mut entropy)?;
    let source = server.dv_attach_source(local.identity(), Instant::now())?;
    let hard = Instant::now()
        .checked_add(Duration::from_secs(2))
        .ok_or(Error::Overflow)?;
    let mut addresses = IgnoreAddresses;
    let active =
        poll_fn(|cx| server.poll_retiring_dv_outputs(cx, &source, hard, &mut addresses)).await;
    assert_eq!(active, Err(Error::NotReady));

    // A CORE SEND to an unknown peer queues SEND_OK on this native stream.
    server.engine.receive_at(
        &core,
        &send(PeerId([9; 32]), 4)?,
        NOW,
        &mut local,
        &mut entropy,
    )?;
    assert!(server.engine().has_queued_output());
    server.dv_begin_retire_source(&source)?;
    let expired = Instant::now();
    let result =
        poll_fn(|cx| server.poll_retiring_dv_outputs(cx, &source, expired, &mut addresses)).await;
    assert_eq!(result, Err(Error::Deadline));
    assert!(server.engine().has_queued_output());
    assert_eq!(server.clients[slot].io.written_cursor(), 0);

    tokio::time::timeout_at(
        hard,
        poll_fn(|cx| server.poll_retiring_dv_outputs(cx, &source, hard, &mut addresses)),
    )
    .await??;
    assert!(server.clients[slot].io.written_cursor() > 0);
    server.dv_retire_source(&source)?;
    assert!(server.clients.slot_of(&core).is_some());

    poll_fn(|cx| server.poll_identity_outputs(cx, &mut addresses)).await?;
    assert!(server.clients.slot_of(&core).is_none());
    let mut written = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), remote.read_to_end(&mut written)).await??;
    Ok(())
}

fn send(peer: PeerId, size: usize) -> Result<Vec<u8>, Error> {
    let mut frame = vec![0; CORE_PREFIX + size];
    MessageHeader::from_total_size(mt::TRANSPORT_SEND, frame.len())?.encode(&mut frame)?;
    frame[8..CORE_PREFIX].copy_from_slice(&peer.0);
    let message = &mut frame[CORE_PREFIX..];
    message.fill(0x6a);
    MessageHeader::from_total_size(MessageType::new(64), size)?.encode(message)?;
    Ok(frame)
}

async fn read_original(io: &mut Framed, peer: &mut TcpStream, frame: &[u8]) -> std::io::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(peer.write_all(frame), async {
            while io.frame().is_none() {
                if matches!(poll_fn(|cx| io.poll_read_status(cx)).await?, ReadStep::Eof) {
                    return Err(std::io::ErrorKind::UnexpectedEof.into());
                }
            }
            Ok(())
        })?;
        Ok(())
    })
    .await?
}

#[tokio::test(flavor = "current_thread")]
async fn dv_cleanup_error_keeps_source_and_native_epoch_for_retry()
-> Result<(), Box<dyn std::error::Error>> {
    let local = Key(EddsaPrivateKey::from_seed([3; 32]));
    let mut server = Server::new(Engine::new(local.identity(), Limits::default())?, 1, 65535)?;
    let (native, mut remote) = crate::test_support::pair().await?;
    let client = server.admit(native)?;
    let slot = server.clients.slot_of(&client).ok_or(Error::Stale)?;
    let epoch = tokio::time::Instant::now();
    let source = server.dv_attach_source(local.identity(), epoch)?;
    let [hi, lo] = gnunet_transport::dv::LEARN_TYPE.to_be_bytes();
    let input = encode(incoming(PeerId([4; 32]), &[0, 4, hi, lo], None))?;
    read_original(server.clients.io_mut(slot), &mut remote, &input).await?;
    let hard = server.clients[slot].lease();
    server.clients.start_input(slot, hard, Some(source.clone()));
    server.dv_begin_retire_source(&source)?;

    // Inject a close failure: the native input still owns the old source, but
    // its Engine client has already gone away.
    server.engine.close(&client)?;
    assert_eq!(server.dv_retire_source(&source), Err(Error::Stale));
    assert!(server.clients.slot_of(&client).is_none());
    assert_eq!(server.engine().dv_current_source(), Some(&source));
    assert_eq!(server.dv_native_epoch, Some(epoch));

    server.dv_retire_source(&source)?;
    assert!(server.engine().dv_current_source().is_none());
    assert_eq!(server.dv_native_epoch, None);
    Ok(())
}

async fn write_original(
    io: &mut Framed,
    peer: &mut TcpStream,
    frame: &mut [u8],
) -> std::io::Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        tokio::try_join!(peer.read_exact(frame), async {
            while io.queued_frames() != 0 {
                poll_fn(|cx| io.poll_write_observed(cx, |_, _, _| {})).await?;
            }
            Ok(())
        })?;
        Ok(())
    })
    .await?
}

fn validate_peer(
    engine: &mut Engine,
    comm: &ClientId,
    local: &mut Key,
    entropy: &mut EntropyFixture,
) -> Result<PeerId, Error> {
    let mut remote = Key(EddsaPrivateKey::from_seed([5; 32]));
    let peer = remote.identity();
    for request in [
        Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"tcp",
        },
        Request::QueueSetup(
            Queue {
                id: 7,
                peer: peer.0,
                network: 1,
                mtu: u32::try_from(MAX_INCOMING).map_err(|_| Error::Overflow)?,
                length: u64::MAX,
                priority: 0,
                status: 0,
            },
            b"tcp-local",
        ),
    ] {
        receive_request(engine, comm, request, local, entropy)?;
    }
    let Some(Output::Frame { client, bytes }) = engine.output() else {
        return Err(Error::NotReady);
    };
    assert_eq!(&client, comm);
    let Response::Send(queue, message_id, target, body) = Response::decode(&bytes)? else {
        return Err(Error::Malformed);
    };
    let challenge = Challenge::decode(body)?;
    let validation = Validation {
        nonce: challenge.nonce,
        origin: challenge.origin,
        validity: ADDRESS_VALIDITY,
        signature: remote.sign_validation(&Validation::signed_region(
            &challenge.nonce,
            ADDRESS_VALIDITY,
        ))?,
    }
    .encode();
    for request in [
        Request::Sent {
            message_id,
            queue,
            peer: target,
            status: 1,
        },
        incoming(peer, &validation, None),
    ] {
        receive_request(engine, comm, request, local, entropy)?;
    }
    assert_eq!(engine.snapshot().connected, 1);
    Ok(peer)
}

#[tokio::test(flavor = "current_thread")]
async fn core_send_keeps_native_storage_until_admitted_then_hands_it_off()
-> Result<(), Box<dyn std::error::Error>> {
    for size in [1024, 60 * 1024] {
        check_core_handoff(size).await?;
    }
    Ok(())
}

async fn check_core_handoff(size: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut local = Key(EddsaPrivateKey::from_seed([3; 32]));
    let mut entropy = EntropyFixture;
    let limits = Limits {
        bytes: MAX_MESSAGE_SIZE,
        ..Limits::default()
    };
    let mut server = Server::new(Engine::new(local.identity(), limits)?, 2, MAX_MESSAGE_SIZE)?;
    let (comm_native, _comm_peer) = crate::test_support::pair().await?;
    let comm = server.admit(comm_native)?;
    let (core_native, mut core_peer) = crate::test_support::pair().await?;
    let core = server.admit(core_native)?;
    let index = server.clients.slot_of(&core).ok_or(Error::Stale)?;
    register_core(&mut server.engine, &core, &mut local, &mut entropy)?;
    let peer = validate_peer(&mut server.engine, &comm, &mut local, &mut entropy)?;

    // Hold a receive debt until CORE grants more credit. The ordinary TX
    // budget now has exactly enough room for the original.
    let held = send(peer, MAX_MESSAGE_SIZE - size)?;
    receive_request(
        &mut server.engine,
        &comm,
        incoming(peer, &held[CORE_PREFIX..], None),
        &mut local,
        &mut entropy,
    )?;
    while server.engine.output().is_some() {}

    let too_large = send(peer, size + 1)?;
    let io = server.clients.io_mut(index);
    read_original(io, &mut core_peer, &too_large).await?;
    let original = io.frame().ok_or(Error::NotReady)?.as_ptr();
    let refused = io.with_frame_input(|input| {
        server
            .engine
            .receive_from_at(&core, input, NOW, &mut local, &mut entropy)
    });
    assert_eq!(refused, Some(Err(Error::Capacity)));
    assert_eq!(io.frame(), Some(too_large.as_slice()));
    assert_eq!(io.frame().ok_or(Error::NotReady)?.as_ptr(), original);
    io.release();

    let request = send(peer, size)?;
    read_original(io, &mut core_peer, &request).await?;
    let original = io.frame().ok_or(Error::NotReady)?[CORE_PREFIX..].as_ptr();
    let mut observer = dv_bridge::NoObserver;
    assert_eq!(
        server.receive_frame(index, NOW, &mut local, &mut entropy, &mut observer, true)?,
        None
    );
    assert_eq!(server.clients[index].io.frame(), Some(request.as_slice()));
    assert_eq!(
        server.receive_frame(index, NOW, &mut local, &mut entropy, &mut observer, false)?,
        Some(Step::Progress)
    );
    assert!(server.clients[index].io.frame().is_none());

    let Some(Output::Frame { client, bytes }) = server.engine.output() else {
        return Err(Error::NotReady.into());
    };
    assert_eq!(client, comm);
    let Response::Send(_, _, destination, body) = Response::decode(&bytes)? else {
        return Err(Error::Malformed.into());
    };
    assert_eq!(destination, peer.0);
    assert_eq!(body, &request[CORE_PREFIX..]);
    assert_eq!(
        body.as_ptr(),
        original,
        "payload must retain the native allocation"
    );
    assert_eq!(bytes.retained_bytes(), SEND_PREFIX + size);

    let Some(Output::Frame { client, bytes }) = server.engine.output() else {
        return Err(Error::NotReady.into());
    };
    assert_eq!(client, core);
    assert_eq!(
        Frame::decode(&bytes)?.header().message_type(),
        mt::TRANSPORT_SEND_OK
    );
    assert_eq!(&bytes[8..], &peer.0);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn communicator_input_moves_to_both_core_queues_and_preserves_flow_credit()
-> Result<(), Box<dyn std::error::Error>> {
    for size in [1024, 60 * 1024] {
        check_communicator_handoff(size).await?;
    }
    Ok(())
}

async fn check_communicator_handoff(size: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut local = Key(EddsaPrivateKey::from_seed([3; 32]));
    let mut entropy = EntropyFixture;
    let mut server = Server::new(
        Engine::new(local.identity(), Limits::default())?,
        3,
        MAX_MESSAGE_SIZE,
    )?;
    let (comm_native, mut comm_peer) = crate::test_support::pair().await?;
    let comm = server.admit(comm_native)?;
    let slot = server.clients.slot_of(&comm).ok_or(Error::Stale)?;
    let (first_native, mut first_peer) = crate::test_support::pair().await?;
    let first = server.admit(first_native)?;
    let (second_native, mut second_peer) = crate::test_support::pair().await?;
    let second = server.admit(second_native)?;
    for core in [&first, &second] {
        register_core(&mut server.engine, core, &mut local, &mut entropy)?;
    }
    let peer = validate_peer(&mut server.engine, &comm, &mut local, &mut entropy)?;

    // Leave two of the four aggregate receive credits for the fanout.
    let primer = send(peer, 4)?;
    receive_request(
        &mut server.engine,
        &comm,
        incoming(peer, &primer[CORE_PREFIX..], None),
        &mut local,
        &mut entropy,
    )?;
    while server.engine.output().is_some() {}

    let request = send(peer, size)?;
    let payload = &request[CORE_PREFIX..];
    let token = [0x53; 8];
    let original = encode(incoming(peer, payload, Some(token)))?;
    let io = server.clients.io_mut(slot);
    read_original(io, &mut comm_peer, &original).await?;
    let address = io.frame().ok_or(Error::NotReady)?[INCOMING_PREFIX..].as_ptr();
    assert_eq!(
        server.receive_frame(
            slot,
            NOW,
            &mut local,
            &mut entropy,
            &mut dv_bridge::NoObserver,
            true
        )?,
        Some(Step::Progress)
    );
    assert!(server.clients[slot].io.frame().is_none());

    for (core, socket) in [(&first, &mut first_peer), (&second, &mut second_peer)] {
        let index = server.clients.slot_of(core).ok_or(Error::Stale)?;
        let Some(Output::Frame { client, bytes }) = server.engine.output() else {
            return Err(Error::NotReady.into());
        };
        assert_eq!(&client, core);
        let frame = Frame::decode(bytes.bytes())?;
        assert_eq!(frame.header().message_type(), mt::TRANSPORT_RECV);
        let (sender, body) = frame.payload().split_at(peer.0.len());
        assert_eq!(sender, peer.0);
        assert_eq!(body, payload);
        assert_eq!(body.as_ptr(), address);
        assert_eq!(bytes.retained_bytes(), original.len());

        let io = server.clients.io_mut(index);
        let mut actual = vec![0; bytes.len()];
        io.queue_tagged(bytes, None)
            .map_err(|rejected| rejected.reason)?;
        write_original(io, socket, &mut actual).await?;
        let frame = Frame::decode(&actual)?;
        assert_eq!(frame.header().message_type(), mt::TRANSPORT_RECV);
        let (sender, body) = frame.payload().split_at(peer.0.len());
        assert_eq!(sender, peer.0);
        assert_eq!(body, payload);
    }
    assert!(server.engine.output().is_none());

    let grant = core_request(mt::TRANSPORT_RECV_OK, 2, peer.0)?;
    for (core, expected) in [(&first, 1), (&second, 0)] {
        server
            .engine
            .receive_at(core, &grant, NOW, &mut local, &mut entropy)?;
        let mut acks = 0;
        while let Some(output) = server.engine.output() {
            if let Output::Frame { client, bytes } = output
                && let Response::Received(actual, sender) = Response::decode(&bytes)?
            {
                assert_eq!(client, comm);
                assert_eq!((actual, sender), (token, peer.0));
                acks += 1;
            }
        }
        assert_eq!(acks, expected);
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_reliable_payload_keeps_its_native_buffer_and_original_receipts()
-> Result<(), Box<dyn std::error::Error>> {
    let mut local = Key(EddsaPrivateKey::from_seed([3; 32]));
    let mut entropy = EntropyFixture;
    let mut server = Server::new(
        Engine::new(local.identity(), Limits::default())?,
        2,
        MAX_MESSAGE_SIZE,
    )?;
    let (comm_native, mut socket) = crate::test_support::pair().await?;
    let comm = server.admit(comm_native)?;
    let slot = server.clients.slot_of(&comm).ok_or(Error::Stale)?;
    let (core_native, _core_peer) = crate::test_support::pair().await?;
    let core = server.admit(core_native)?;
    register_core(&mut server.engine, &core, &mut local, &mut entropy)?;
    let peer = validate_peer(&mut server.engine, &comm, &mut local, &mut entropy)?;

    let primer = send(peer, 4)?;
    for _ in 0..4 {
        receive_request(
            &mut server.engine,
            &comm,
            incoming(peer, &primer[CORE_PREFIX..], None),
            &mut local,
            &mut entropy,
        )?;
    }
    while server.engine.output().is_some() {}

    let request = send(peer, 60 * 1024)?;
    let payload = &request[CORE_PREFIX..];
    let uuid = [0x29; 16];
    let token = [0x41; 8];
    let mut envelope = vec![0; 24 + payload.len()];
    Reliable {
        countdown: 0,
        uuid,
        message: payload,
    }
    .encode(&mut envelope)?;
    let original = encode(incoming(peer, &envelope, Some(token)))?;
    let io = server.clients.io_mut(slot);
    read_original(io, &mut socket, &original).await?;
    let payload_offset = original.len() - payload.len();
    let address = io.frame().ok_or(Error::NotReady)?[payload_offset..].as_ptr();
    assert_eq!(
        server.receive_frame(
            slot,
            NOW,
            &mut local,
            &mut entropy,
            &mut dv_bridge::NoObserver,
            false
        )?,
        Some(Step::Progress)
    );
    assert!(server.clients[slot].io.frame().is_none());

    let receipts = |engine: &mut Engine| -> Result<(usize, usize), Error> {
        let (mut network, mut ipc) = (0, 0);
        while let Some(Output::Frame { client, bytes }) = engine.output() {
            assert_eq!(client, comm);
            match Response::decode(&bytes)? {
                Response::Send(_, _, sender, ack)
                    if Frame::decode(ack)?.header().message_type()
                        == mt::TRANSPORT_RELIABILITY_ACK =>
                {
                    assert_eq!(sender, peer.0);
                    for (_, received) in acknowledgements(ack)? {
                        assert_eq!(received, uuid);
                        network += 1;
                    }
                }
                Response::Received(received, sender) => {
                    assert_eq!((received, sender), (token, peer.0));
                    ipc += 1;
                }
                _ => {}
            }
        }
        Ok((network, ipc))
    };
    assert_eq!(receipts(&mut server.engine)?, (1, 0));

    let grant = core_request(mt::TRANSPORT_RECV_OK, 1, peer.0)?;
    server
        .engine
        .receive_at(&core, &grant, NOW, &mut local, &mut entropy)?;
    let Some(Output::Frame { client, bytes }) = server.engine.output() else {
        return Err(Error::NotReady.into());
    };
    assert_eq!(client, core);
    let frame = Frame::decode(bytes.bytes())?;
    assert_eq!(frame.header().message_type(), mt::TRANSPORT_RECV);
    let (sender, body) = frame.payload().split_at(peer.0.len());
    assert_eq!(sender, peer.0);
    assert_eq!(body, payload);
    assert_eq!(body.as_ptr(), address);
    assert_eq!(bytes.retained_bytes(), original.len());
    assert_eq!(receipts(&mut server.engine)?, (0, 0));

    let grant = core_request(mt::TRANSPORT_RECV_OK, 4, peer.0)?;
    server
        .engine
        .receive_at(&core, &grant, NOW, &mut local, &mut entropy)?;
    assert_eq!(receipts(&mut server.engine)?, (0, 1));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dv_admission_transfers_native_storage_after_a_refusal()
-> Result<(), Box<dyn std::error::Error>> {
    for wrapped in [false, true] {
        let mut local = Key(EddsaPrivateKey::from_seed([3; 32]));
        let mut entropy = EntropyFixture;
        let mut server = Server::new(
            Engine::new(local.identity(), Limits::default())?,
            1,
            MAX_MESSAGE_SIZE,
        )?;
        let (native, mut socket) = crate::test_support::pair().await?;
        let comm = server.admit(native)?;
        let slot = server.clients.slot_of(&comm).ok_or(Error::Stale)?;
        let peer = validate_peer(&mut server.engine, &comm, &mut local, &mut entropy)?;
        while server.engine.output().is_some() {}
        let source = server.dv_attach_source(local.identity(), tokio::time::Instant::now())?;

        // This is an opaque wire fixture. The callback observes storage and
        // local flow ownership; it never asserts BOX authentication.
        let ciphertext = [0x52; 8192];
        let mut packet = vec![0; BOX_PREFIX + ciphertext.len()];
        BoxHeader {
            without_fc: false,
            encapsulation: [1; 32],
            nonce: [2; 24],
            mac: [3; 16],
        }
        .encode(&[], &ciphertext, &mut packet)?;
        let token = [0x67; 8];
        let input = if wrapped {
            let mut reliable = vec![0; 24 + packet.len()];
            Reliable {
                countdown: 0,
                uuid: [4; 16],
                message: &packet,
            }
            .encode(&mut reliable)?;
            encode(incoming(peer, &reliable, Some(token)))?
        } else {
            encode(incoming(peer, &packet, Some(token)))?
        };
        let hard = server.clients[slot]
            .lease()
            .min(tokio::time::Instant::now() + Duration::from_secs(5));
        read_original(server.clients.io_mut(slot), &mut socket, &input).await?;
        server.clients.start_input(slot, hard, Some(source.clone()));
        let offset = input.len() - packet.len();
        let pointer = server.clients[slot].io.frame().ok_or(Error::NotReady)?[offset..].as_ptr();
        let transfer = |mut frame: FrameInput<'_>| {
            assert_eq!(frame.bytes().as_ptr(), pointer);
            frame
                .take_buffer(0..=MAX_MESSAGE_SIZE, MAX_MESSAGE_SIZE)
                .ok_or(Error::NotReady)
        };

        let (origin, body) = if wrapped {
            assert_eq!(
                server.receive_frame(
                    slot,
                    NOW,
                    &mut local,
                    &mut entropy,
                    &mut dv_bridge::NoObserver,
                    true
                )?,
                Some(Step::Progress),
            );
            assert!(server.clients[slot].io.frame().is_none());
            let inbox = server.dv_inbox().ok_or(Error::NotReady)?;
            assert_eq!(inbox.bytes.as_ptr(), pointer);
            let (id, until, absolute) = (inbox.id, inbox.until, inbox.absolute_until);
            let refusal = server
                .dv_try_inbox(&id, |_, original, frame| {
                    assert_eq!(frame.bytes().as_ptr(), pointer);
                    Err::<(), _>(original)
                })?
                .err()
                .ok_or(Error::Conflict)?;
            let waiting = server.dv_inbox().ok_or(Error::NotReady)?;
            assert_eq!((waiting.until, waiting.absolute_until), (until, absolute));
            assert_eq!(waiting.id, refusal.current);
            assert_eq!(waiting.bytes.as_ptr(), pointer);
            let stale = server
                .dv_finish_input(refusal.original)
                .err()
                .ok_or(Error::Conflict)?;
            assert_eq!(stale.reason, Error::Stale);
            server
                .dv_try_inbox(&refusal.current, |_, original, frame| {
                    Ok((original, transfer(frame)?))
                })?
                .map_err(
                    |refusal: gnunet_transport::dv_bridge::InboxRefusal<Error>| refusal.original,
                )?
        } else {
            let refused = server
                .dv_try_input(&source, &comm, NOW, |_, origin, frame, budget| {
                    assert_eq!(budget.hard, hard);
                    assert_eq!(frame.bytes().as_ptr(), pointer);
                    Err::<(), _>(origin)
                })?
                .and_then(Result::err)
                .ok_or(Error::Conflict)?;
            assert_eq!(server.clients[slot].io.frame(), Some(input.as_slice()));
            assert_eq!(server.clients[slot].input(), Some(hard));
            let stale = server
                .dv_finish_input(refused)
                .err()
                .ok_or(Error::Conflict)?;
            assert_eq!(stale.reason, Error::Stale);
            server
                .dv_try_input(&source, &comm, NOW, |_, original, frame, budget| {
                    assert_eq!(budget.hard, hard);
                    Ok::<_, Error>((original, transfer(frame)?))
                })?
                .ok_or(Error::NotReady)??
        };
        assert_eq!(body.bytes(), packet);
        assert_eq!(body.as_ptr(), pointer);
        assert_eq!(body.retained_bytes(), input.len());
        assert!(server.clients[slot].io.frame().is_none() && server.dv_inbox().is_none());
        assert_eq!(server.dv_source_debts(&source), 1);
        assert!(server.engine.output().is_none());
        server
            .dv_finish_input(origin)
            .map_err(|refusal| refusal.reason)?;
        assert_eq!(server.dv_source_debts(&source), 0);
        let Some(Output::Frame { client, bytes }) = server.engine.output() else {
            return Err(Error::NotReady.into());
        };
        assert_eq!(client, comm);
        assert_eq!(Response::decode(&bytes)?, Response::Received(token, peer.0));
    }
    Ok(())
}

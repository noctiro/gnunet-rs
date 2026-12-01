use super::*;
use gnunet_crypto::{EddsaPrivateKey, Entropy};
use gnunet_session_crypto::exchange::EcdheSecret;
use gnunet_transport::PeerId;
use gnunet_transport_dv_crypto::{Instance, RecipientKey, cache, replay};

struct TestEntropy(u8);

impl Entropy for TestEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        for byte in output {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "verify the original allocation, byte charge and slot lifetime"
)]
fn owned_open_keeps_the_ingress_charge_until_the_original_receipt_ends() -> Result<(), Error> {
    const MESSAGE: [u8; HEADER_LEN] = [0, 4, 0, 0];
    const FRAME_BYTES: usize = OVERHEAD + MESSAGE.len();
    let instance = Instance::new();
    let sender_key = EddsaPrivateKey::from_seed([37; 32]);
    let sender = instance.source(PeerId(*sender_key.public_key().as_bytes()), 0, 100)?;
    let seed = [45; 32];
    let target = PeerId(*EddsaPrivateKey::from_seed(seed).public_key().as_bytes());
    let local = instance.source(target, 0, 100)?;
    let recipient = RecipientKey::new(target, EcdheSecret::from_eddsa_seed(seed))?;
    let mut send = sender
        .task(8, 1, 80)?
        .prepare_seal(target, 1, &mut TestEntropy(1))?
        .certify_local(&sender_key, 2, 8)?;
    let mut raw = [0; FRAME_BYTES];
    send.seal(
        sender.task(8, 3, 90)?,
        3,
        cache::Packet {
            route: &[],
            without_fc: false,
            message: &MESSAGE,
        },
        &mut [0; FRAME_BYTES - dv::BOX_PREFIX],
        &mut raw,
    )?;
    let encapsulation = dv::BoxPacket::decode(&raw)?.encapsulation()?;
    let mut slots = [cache::ReceiveSlot::new()];
    let mut cache = cache::ReceiveCache::new(&mut slots)?;
    let material =
        cache::ReceiveMaterial::local(local.task(0, 3, 90)?, encapsulation, &recipient, 3)?;
    let id = cache.insert(0, material, 3)?;
    let mut buffers = ReceivePlan::new(NonZeroUsize::MIN, FRAME_BYTES)?.buffers();
    let frame = FrameBuffer::copy_from(&raw, 48)?;
    let capacity = frame.retained_bytes();
    assert!(capacity > FRAME_BYTES);
    let inner_addr = frame.as_ptr().wrapping_add(OVERHEAD);
    let mut packet_bytes = PacketBytes::new(capacity);
    let mut frame = packet_bytes.retain(frame);
    let opened = buffers.reserve(FRAME_BYTES)?.ok_or(Error::NotReady)?.open(
        cache.opener(id)?,
        local.task(0, 4, 70)?,
        4,
        &mut frame,
        &mut packet_bytes,
    )?;
    assert!(frame.is_empty());
    assert_eq!(packet_bytes.room(), 0);
    assert!(buffers.reserve(FRAME_BYTES)?.is_none());
    let mut peers = [replay::PeerSlot::new()];
    let mut nonces = [replay::NonceSlot::new()];
    let mut replay = replay::Replay::new(&local, &mut peers, &mut nonces, Default::default())?;
    let mut admitted = replay.admit(opened, 4).map_err(|_| Error::Conflict)?;
    let received = admitted.message(5)?;
    assert_eq!(received, MESSAGE);
    assert_eq!(received.as_ptr(), inner_addr);
    let refused = admitted.try_deliver(5, |input| {
        assert_eq!(input.bytes(), MESSAGE);
        Err::<(), _>(Error::WouldBlock)
    })?;
    assert_eq!(refused, Err(Error::WouldBlock));
    assert_eq!(admitted.message(5)?.as_ptr(), inner_addr);
    assert!(buffers.reserve(FRAME_BYTES)?.is_none());
    assert_eq!(packet_bytes.room(), 0);

    let detached = admitted.try_deliver(5, |mut input| {
        input
            .take_buffer(0..=usize::MAX, capacity)
            .ok_or(Error::Capacity)
    })??;
    assert_eq!(detached.as_ptr(), inner_addr);
    assert_eq!(packet_bytes.room(), 0);
    buffers.recycle(admitted.recycle(), &mut packet_bytes)?;
    assert_eq!(packet_bytes.room(), capacity);
    assert_eq!(detached.bytes(), MESSAGE);
    drop(detached);

    *raw.last_mut().ok_or(Error::Truncated)? ^= 1;
    let mut frame = packet_bytes.retain(FrameBuffer::copy_from(&raw, 48)?);
    let refusal = buffers.reserve(FRAME_BYTES)?.ok_or(Error::NotReady)?.open(
        cache.opener(id)?,
        local.task(0, 5, 70)?,
        5,
        &mut frame,
        &mut packet_bytes,
    );
    assert!(matches!(refusal, Err(Error::Authentication)));
    assert!(frame.is_empty());
    assert_eq!(packet_bytes.room(), capacity);
    assert!(buffers.reserve(FRAME_BYTES)?.is_some());
    Ok(())
}

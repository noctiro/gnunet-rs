//! One pure packed-inner debt model; write/ACK callbacks are explicit premises,
//! not executed TUN/CADET/native interoperability or a device simulation.
#![cfg(feature = "alloc")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "One focused model checks packed receipt scope and atomic bounded refusal"
)]
use gnunet_exit::{
    Address, AfProfile, Family, PeerProfiles,
    engine::{Config, Effect, Engine, Limits, Target},
    nat::{Entropy, Pool},
    policy::{Policy, Prefix},
};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::vpn::PeerMessage;
use std::num::NonZeroUsize;
struct ModelEntropy(u8);
impl Entropy for ModelEntropy {
    fn fill(&mut self, b: &mut [u8]) -> Result<(), Error> {
        for v in b {
            self.0 = self.0.wrapping_add(17);
            *v = self.0;
        }
        Ok(())
    }
}
fn message() -> Result<Vec<u8>, Error> {
    let m = PeerMessage::UdpInternet {
        address: Address::V4([203, 0, 113, 9]),
        source: 0,
        destination: 53,
        payload: b"data",
    };
    let mut b = vec![0; m.encoded_len()?];
    m.encode_with_profile(&mut b, AfProfile::LINUX)?;
    Ok(b)
}
#[test]
fn packed_inner_ready_is_not_outer_ack_and_capacity_preserves_original() -> Result<(), Error> {
    let config = Config {
        policy: Policy {
            ipv4: true,
            ipv6: false,
            rules: gnunet_exit::policy::InternetRules::Ordered {
                rules: &[],
                default_allow: true,
            },
        },
        ipv4: Some(Pool {
            subnet: Prefix {
                address: Address::V4([10, 23, 0, 1]),
                bits: 24,
            },
        }),
        ipv6: None,
        services: &[],
        dns: false,
        peer_profiles: &PeerProfiles::LINUX,
    };
    let mut engine = Engine::new(
        config,
        Limits {
            processing_receipts: 2,
            ..Limits::default()
        },
    )?;
    let source = engine.attached()?;
    const HOST_PREFIX: usize = 4;
    let tun = engine.tun_attached(HOST_PREFIX)?;
    let flow = engine.accept(
        &source,
        [7; 32],
        Target::Internet(Family::V4),
        MonoInstant(1),
    )?;
    let other = engine.accept(
        &source,
        [8; 32],
        Target::Internet(Family::V4),
        MonoInstant(1),
    )?;
    let mut entropy = ModelEntropy(1);
    let data = message()?;
    let two = NonZeroUsize::new(2).ok_or(Error::InvalidInput)?;
    let batch = engine.begin_batch(&flow, two, MonoInstant(2))?;
    assert_eq!(
        engine
            .begin_batch(&other, NonZeroUsize::MIN, MonoInstant(2))
            .err(),
        Some(Error::WouldBlock),
        "the whole budget is reserved before the first inner frame"
    );
    let first = engine.receive_batched(&batch, &data, MonoInstant(2), &mut entropy)?;
    let output = engine.tun_output().ok_or(Error::NotReady)?;
    let write = output.write;
    let address = output.bytes.as_ptr();
    let len = output.bytes.len();
    assert_eq!(
        engine.submit_tun::<(), Error>(&tun, &write, |_| Err(Error::WouldBlock)),
        Err(Error::WouldBlock)
    );
    let pending = engine.tun_output().ok_or(Error::NotReady)?;
    assert_eq!(pending.write, write);
    assert_eq!(pending.bytes.as_ptr(), address);
    let submitted = engine.submit_tun(&tun, &write, |mut packet| {
        packet
            .take_buffer_with_prefix(HOST_PREFIX, len + HOST_PREFIX)
            .ok_or(Error::Capacity)
    })?;
    assert_eq!(submitted[HOST_PREFIX..].as_ptr(), address);
    assert!(engine.tun_output().is_none());
    assert!(engine.effect().is_none());
    assert_eq!(
        engine.receive_batched(&batch, &data, MonoInstant(2), &mut entropy),
        Err(Error::WouldBlock)
    );
    drop(submitted);
    engine.tun_written(&tun, &write)?;
    let Some(Effect::Processed { input, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(input, first);
    assert_eq!(engine.acknowledged(&input), Err(Error::NotReady));
    engine.processing_batched(&batch, &input)?;
    assert_eq!(engine.batch_acknowledged(&batch), Err(Error::NotReady));
    // No native outer ACK has happened. A second inner frame can nevertheless
    // enter the same original flow after the first real forwarding write.
    let second = engine.receive_batched(&batch, &data, MonoInstant(3), &mut entropy)?;
    let original_deadline = MonoInstant(2 + engine.input_lifetime());
    let output = engine.tun_output().ok_or(Error::NotReady)?;
    assert_eq!(output.expires, original_deadline);
    let write = output.write;
    engine.tun_written(&tun, &write)?;
    let Some(Effect::Processed { input, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(input, second);
    assert_eq!(engine.processing_batched(&batch, &first), Err(Error::Stale));
    engine.processing_batched(&batch, &input)?;
    assert_eq!(
        engine.receive_batched(&batch, &data, MonoInstant(3), &mut entropy),
        Err(Error::Conflict),
        "the original outer frame declared exactly two inner frames"
    );
    assert_eq!(
        engine
            .begin_batch(&other, NonZeroUsize::MIN, MonoInstant(3))
            .err(),
        Some(Error::WouldBlock)
    );
    assert_eq!(engine.batch_retired(&batch), Err(Error::NotReady));
    // The real outer ACK releases both reservations at once.
    engine.batch_acknowledged(&batch)?;
    let replacement = engine.begin_batch(&flow, NonZeroUsize::MIN, MonoInstant(4))?;
    assert_eq!(engine.batch_acknowledged(&batch), Err(Error::Stale));
    let other_batch = engine.begin_batch(&other, NonZeroUsize::MIN, MonoInstant(4))?;
    let third = engine.receive_batched(&other_batch, &data, MonoInstant(5), &mut entropy)?;
    let write = engine.tun_output().ok_or(Error::NotReady)?.write;
    engine.tun_written(&tun, &write)?;
    let Some(Effect::Processed { input, .. }) = engine.effect() else {
        return Err(Error::NotReady);
    };
    assert_eq!(input, third);
    assert_eq!(
        engine.processing_batched(&replacement, &third),
        Err(Error::Stale)
    );
    engine.processing_batched(&other_batch, &third)?;
    engine.close(&other)?;
    assert_eq!(
        engine
            .begin_batch(&other, NonZeroUsize::MIN, MonoInstant(5))
            .err(),
        Some(Error::Closed),
        "logical closure refuses new ingress before the native close"
    );
    assert_eq!(engine.batch_retired(&other_batch), Err(Error::NotReady));
    assert!(engine.next_closed().is_none());
    // An ACK already in the native writer can still complete during closure.
    engine.batch_acknowledged(&other_batch)?;
    engine.closed(&other)?;
    assert_eq!(engine.next_closed().ok_or(Error::NotReady)?.flow, other);

    // Actual source loss settles an unfinished batch without inventing an ACK.
    engine.source_lost(&source)?;
    engine.tun_lost(&tun, None)?;
    assert!(engine.is_quiescent());
    assert_eq!(engine.batch_acknowledged(&replacement), Err(Error::Stale));
    Ok(())
}

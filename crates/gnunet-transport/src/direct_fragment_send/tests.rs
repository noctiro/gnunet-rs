use super::*;
use gnunet_hash::fingerprint::{self, Buffer};

const MTU: u16 = 64;
const RETENTION: RelativeTime = RelativeTime::from_micros(100);

struct TestEntropy;

impl Entropy for TestEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(0x35);
        Ok(())
    }
}

fn frame() -> [u8; 72] {
    let mut frame = [43; 72];
    frame[..4].copy_from_slice(&[0, 72, 0, 83]);
    frame
}

#[test]
fn refused_attempt_keeps_its_id_and_each_admission_advances_the_original() -> Result<(), Error> {
    let mut sender = Sender::new(NonZeroU16::new(MTU).ok_or(Error::InvalidInput)?, RETENTION)?;
    let frame = frame();
    let mut source = fingerprint::Original::new(&frame);
    let mut scratch = [0; 64];
    let mut first = ([0; 8], [0; 16]);
    assert_eq!(
        sender.send(
            MonoInstant(1),
            &mut source.view(),
            &mut TestEntropy,
            |wire, span| {
                assert_eq!(span, Span::Partial);
                let [prefix, body] = wire.slices();
                assert_eq!(prefix.len(), FRAGMENT_HEADER_LEN);
                assert!(core::ptr::eq(body, &frame[..32]));
                let size = wire.encode(&mut scratch)?;
                let fragment = Fragment::decode(&scratch[..size])?;
                first = (fragment.message_id, fragment.ack);
                assert_eq!(fragment.offset, 0);
                assert_eq!(fragment.body, &frame[..32]);
                Err::<(), _>(Error::WouldBlock)
            },
        ),
        Err(Error::WouldBlock)
    );
    assert_eq!(sender.deadline(), Some(MonoInstant(101)));

    let initial = sender.send(
        MonoInstant(2),
        &mut source.view(),
        &mut TestEntropy,
        |wire, span| {
            assert_eq!(span, Span::Partial);
            let size = wire.encode(&mut scratch)?;
            let fragment = Fragment::decode(&scratch[..size])?;
            assert_eq!((fragment.message_id, fragment.ack), first);
            assert_eq!(fragment.total, 72);
            assert_eq!(fragment.offset, 0);
            Ok(fragment.ack)
        },
    )?;
    assert_eq!(initial, Progress::Partial(first.1));
    // The first eight bytes of AES256(key, "GNUNET Fragment\0") plus serial 1,
    // and AES256(key, "FRAGACK\0" || 1u64.to_be_bytes()), computed with OpenSSL.
    assert_eq!(first.0, 0x7182_2181_069f_5ed7_u64.to_be_bytes());
    assert_eq!(
        first.1,
        0xcbad_2f41_744e_ad00_2db8_72ad_1962_7d6b_u128.to_be_bytes()
    );

    let second = sender.send(
        MonoInstant(3),
        &mut source.view(),
        &mut TestEntropy,
        |wire, span| {
            assert_eq!(span, Span::Partial);
            let size = wire.encode(&mut scratch)?;
            let fragment = Fragment::decode(&scratch[..size])?;
            assert_eq!(fragment.message_id, first.0);
            assert_ne!(fragment.ack, first.1);
            assert_eq!(fragment.offset, 32);
            assert_eq!(fragment.body, &frame[32..64]);
            Ok(fragment.ack)
        },
    )?;
    let Progress::Partial(second_id) = second else {
        return Err(Error::Conflict);
    };

    assert_eq!(
        sender.send(
            MonoInstant(4),
            &mut source.view(),
            &mut TestEntropy,
            |wire, span| {
                assert_eq!(span, Span::Final);
                let size = wire.encode(&mut scratch)?;
                let fragment = Fragment::decode(&scratch[..size])?;
                assert_eq!(fragment.message_id, first.0);
                assert_ne!(fragment.ack, first.1);
                assert_ne!(fragment.ack, second_id);
                assert_eq!(fragment.offset, 64);
                assert_eq!(fragment.body, &frame[64..]);
                Ok(())
            },
        )?,
        Progress::Complete(())
    );
    assert!(!sender.is_active());
    assert_eq!(sender.deadline(), None);
    Ok(())
}

#[test]
fn mutation_expiry_and_validation_loss_do_not_replay_an_original() -> Result<(), Error> {
    let mut sender = Sender::new(NonZeroU16::new(MTU).ok_or(Error::InvalidInput)?, RETENTION)?;
    let mut source = Buffer::new(frame());
    source.retain(72)?;
    let mut scratch = [0; 64];
    let mut refused = ([0; 8], [0; 16]);
    assert_eq!(
        sender.send(
            MonoInstant(0),
            &mut source.view().ok_or(Error::NotReady)?,
            &mut TestEntropy,
            |wire, _span| {
                let size = wire.encode(&mut scratch)?;
                let fragment = Fragment::decode(&scratch[..size])?;
                refused = (fragment.message_id, fragment.ack);
                Err::<(), _>(Error::WouldBlock)
            },
        ),
        Err(Error::WouldBlock)
    );
    assert_eq!(source.writable(), Err(Error::WouldBlock));
    source.clear();
    let mut replacement = frame();
    replacement[71] ^= 1;
    source.writable()?.copy_from_slice(&replacement);
    source.retain(replacement.len())?;
    let mut replacement = source.view().ok_or(Error::NotReady)?;
    let reject_late_admission = |_: FrameParts<'_>, _| Err::<(), _>(Error::Io);
    assert_eq!(
        sender.send(
            MonoInstant(99),
            &mut replacement,
            &mut TestEntropy,
            reject_late_admission,
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        sender.send(
            MonoInstant(100),
            &mut replacement,
            &mut TestEntropy,
            reject_late_admission,
        ),
        Err(Error::Deadline)
    );
    sender.cancel();
    assert_eq!(sender.deadline(), None);
    assert_eq!(
        sender.send(
            MonoInstant(102),
            &mut replacement,
            &mut TestEntropy,
            |wire, _span| {
                let size = wire.encode(&mut scratch)?;
                let fragment = Fragment::decode(&scratch[..size])?;
                assert_ne!(fragment.message_id, refused.0);
                assert_ne!(fragment.ack, refused.1);
                assert_eq!(fragment.offset, 0);
                Ok(())
            },
        )?,
        Progress::Partial(())
    );
    Ok(())
}

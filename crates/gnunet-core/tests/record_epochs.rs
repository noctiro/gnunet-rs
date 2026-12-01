//! Receive epoch transitions exercised with real CAKE records.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Fallible protocol tests assert wire and replay behavior"
)]

use gnunet_core::record::{EpochRejection, ReceiveError, Receiver, Sender};
use gnunet_session_crypto::Prk;
use gnunet_types::Error;

const MESSAGE: [u8; 8] = [0, 8, 0, 9, 1, 2, 3, 4];

fn seal(sender: &mut Sender) -> Result<Vec<u8>, Error> {
    let mut output = [0; 64];
    let size = sender.seal(0, &MESSAGE, &mut output)?;
    Ok(output[..size].to_vec())
}

#[test]
fn receive_keeps_replay_history_across_reordering_and_a_failed_two_ring_advance()
-> Result<(), Error> {
    let seed = [0xa3; 32];
    let mut sender = Sender::new(Prk::from_bytes(seed), 0, 0);
    let mut receiver = Receiver::new(Prk::from_bytes(seed), false, true)?;
    let mut plaintext = [0; MESSAGE.len()];
    assert_eq!(
        receiver.open(&seal(&mut sender)?, &mut plaintext),
        Err(Error::Replay)
    );

    let first = seal(&mut sender)?;
    assert_eq!(receiver.open(&first, &mut plaintext)?, (1, MESSAGE.len()));
    let reordered = seal(&mut sender)?;
    sender.update(0)?;
    let next = seal(&mut sender)?;
    assert_eq!(receiver.open(&next, &mut plaintext)?, (0, MESSAGE.len()));
    assert_eq!(
        receiver.open(&reordered, &mut plaintext)?,
        (2, MESSAGE.len())
    );
    assert_eq!(receiver.open(&next, &mut plaintext), Err(Error::Replay));

    for _ in 1..11 {
        sender.update(0)?;
    }
    let expires = seal(&mut sender)?;
    sender.update(0)?;
    let survives = seal(&mut sender)?;
    for _ in 12..21 {
        sender.update(0)?;
    }
    let through_two_rings = seal(&mut sender)?;
    let mut bad = through_two_rings.clone();
    let last = bad.last_mut().ok_or(Error::Truncated)?;
    *last ^= 1;
    assert_eq!(
        receiver.open(&bad, &mut plaintext),
        Err(Error::Authentication)
    );
    assert_eq!(plaintext, [0; MESSAGE.len()]);
    assert_eq!(receiver.maximum_epoch(), 1);
    assert_eq!(receiver.open(&first, &mut plaintext), Err(Error::Replay));

    assert_eq!(
        receiver.open(&through_two_rings, &mut plaintext)?,
        (0, MESSAGE.len())
    );
    assert_eq!(receiver.maximum_epoch(), 21);
    assert_eq!(
        receiver.open_classified(&expires, &mut plaintext),
        Err(ReceiveError::RejectedEpoch(EpochRejection::TooOld))
    );
    assert_eq!(
        receiver.open(&survives, &mut plaintext)?,
        (0, MESSAGE.len())
    );
    assert_eq!(plaintext, MESSAGE);
    assert_eq!(receiver.maximum_epoch(), 21);
    assert_eq!(
        receiver.open(&through_two_rings, &mut plaintext),
        Err(Error::Replay)
    );
    Ok(())
}

#[test]
fn prefetched_epochs_are_usable_before_a_committed_advance() -> Result<(), Error> {
    let seed = [0xc3; 32];
    let mut sender = Sender::new(Prk::from_bytes(seed), 0, 0);
    let mut receiver = Receiver::new(Prk::from_bytes(seed), true, false)?;
    let mut plaintext = [0; MESSAGE.len()];
    let initial = seal(&mut sender)?;
    for _ in 0..9 {
        sender.update(0)?;
    }
    let prefetched = seal(&mut sender)?;
    assert_eq!(receiver.maximum_epoch(), 9);
    assert_eq!(receiver.open(&initial, &mut plaintext)?, (0, MESSAGE.len()));
    assert_eq!(
        receiver.open(&prefetched, &mut plaintext)?,
        (0, MESSAGE.len())
    );
    assert_eq!(receiver.open(&initial, &mut plaintext), Err(Error::Replay));
    assert_eq!(receiver.maximum_epoch(), 9);
    Ok(())
}

//! Public framing, inventory, and scheduling tests.
#![expect(
    clippy::panic_in_result_fn,
    reason = "State assertions fail the model while setup errors propagate"
)]

use crate::*;
use gnunet_crypto::EddsaPrivateKey;
use gnunet_hello::{AbsoluteTime, HelloBuilder, SignatureProfile};

#[test]
fn public_framing_and_failed_test_preserves_history() -> Result<(), Error> {
    let ad = Advertisement::new(b"https://host.invalid/list")?;
    let mut encoded = [0; 128];
    let length = ad.encode(&mut encoded)?;
    assert_eq!(&encoded[2..4], &[0, 160]);
    assert_eq!(Advertisement::decode(&encoded[..length])?.uri(), ad.uri());
    assert!(Advertisement::decode(&encoded[..length - 1]).is_err());
    let mut frames = Frames::new(&[0, 4, 0, 16, 0, 4, 0, 16], 8)?;
    assert_eq!(frames.next().transpose()?.map(<[u8]>::len), Some(4));
    assert_eq!(frames.next().transpose()?.map(<[u8]>::len), Some(4));
    assert!(frames.next().is_none());
    assert!(Frames::new(&[0, 8, 0, 16], 8)?.next().transpose().is_err());
    let limits = Limits {
        urls: 1,
        learned: 1,
        hellos: 1,
        hello_bytes: 256,
        ..Default::default()
    };
    let modes = Modes {
        learning: true,
        ..Default::default()
    };
    let mut core = Core::new(limits, modes, &[], 0)?;
    let old = Uri::copy_from(b"https://old.invalid/")?;
    core.restore(Learned {
        uri: old.clone(),
        quality: 10,
        times_used: 0,
        created: 0,
        last_used: 0,
        hello_count: 0,
    })?;
    let new = Uri::copy_from(b"https://new.invalid/")?;
    let origin = Advertiser {
        source: 7,
        peer: [0x13; 32],
    };
    assert!(core.advertise(new.clone(), origin, true, 3_000_000)?);
    assert_eq!(
        core.learned().next().map(|row| row.uri.bytes()),
        Some(old.bytes())
    );
    let fetch = core
        .next(3_000_000, 0, 60_000_000)?
        .ok_or(Error::NotReady)?;
    core.finish(&fetch.job, DownloadOutcome::default(), 4_000_000)?;
    assert_eq!(
        core.learned().next().map(|row| row.uri.bytes()),
        Some(old.bytes())
    );
    assert_eq!(core.retire_without_time(&fetch.job), Err(Error::Stale));
    assert!(core.advertise(new.clone(), origin, true, 6_000_000)?);
    let next = core
        .next(6_000_000, 0, 60_000_000)?
        .ok_or(Error::NotReady)?;
    assert_ne!(fetch.job, next.job);
    core.finish(
        &next.job,
        DownloadOutcome {
            complete: true,
            ..Default::default()
        },
        7_000_000,
    )?;
    assert_eq!(
        core.learned().next().map(|row| row.uri.bytes()),
        Some(new.bytes())
    );
    assert_eq!(core.restore_retry_delay(u64::MAX), Err(Error::InvalidInput));
    Ok(())
}

const SECOND: u64 = 1_000_000;

fn signed_frame(seed: u8, checked: u64, expires: u64) -> Result<HelloFrame, Error> {
    const LIMITS: gnunet_hello::Limits = gnunet_hello::Limits {
        maximum_input_bytes: 512,
        maximum_address_bytes: 64,
        maximum_addresses: 1,
    };
    const PROFILE: SignatureProfile = SignatureProfile::Gnunet029;
    let key = EddsaPrivateKey::from_seed([seed; 32]);
    let mut scratch = [0; 64];
    let mut builder = HelloBuilder::new(&mut scratch, LIMITS);
    let _ = builder.add_address(b"tcp://127.0.0.1:2086")?;
    let hello = builder.sign(&key, AbsoluteTime::from_micros(expires), PROFILE)?;
    let mut frame = [0; 512];
    let length = hello.encode_message(&mut frame)?;
    HelloFrame::verify(&frame[..length], &mut scratch, LIMITS, PROFILE, checked)
}

#[test]
fn expiry_tracks_replacement_and_removal_in_publication_order() -> Result<(), Error> {
    let now = 10 * SECOND;
    let earliest = 20 * SECOND;
    let tied = 30 * SECOND;
    let latest = 40 * SECOND;
    let mut core = Core::new(
        Limits {
            hellos: 3,
            ..Limits::default()
        },
        Modes::default(),
        &[],
        now,
    )?;
    let first = signed_frame(1, now, earliest)?;
    let second = signed_frame(2, now, tied)?;
    let third = signed_frame(3, now, tied)?;
    let peers = [first.peer(), second.peer(), third.peer()];
    for frame in [first, second, third] {
        assert!(core.accept(frame, now)?);
    }
    assert_eq!(core.next_expiry(), Some(earliest));
    let revision = core.revision();
    assert!(!core.accept(signed_frame(1, now, earliest)?, now)?);
    assert!(matches!(
        core.accept(signed_frame(4, now, earliest - 1)?, now),
        Err(Error::Capacity)
    ));
    assert_eq!(core.revision(), revision);
    assert_eq!(core.next_expiry(), Some(earliest));

    assert!(core.accept(signed_frame(1, now + 1, latest)?, now + 1)?);
    assert_eq!(core.next_expiry(), Some(tied));
    assert!(core.hellos(now + 1).map(HelloFrame::peer).eq(peers));
    assert!(
        core.hellos(now)
            .map(HelloFrame::peer)
            .eq(peers[1..].iter().copied())
    );
    assert!(core.remove(peers[1])?);
    assert_eq!(core.next_expiry(), Some(tied));
    assert!(!core.expire(tied - 1)?);
    assert_eq!(core.revision(), revision + 2);
    assert!(core.expire(tied)?);
    assert_eq!(core.revision(), revision + 3);
    assert_eq!(core.next_expiry(), Some(latest));
    assert!(core.hellos(tied - 1).map(HelloFrame::peer).eq([peers[0]]));

    assert!(core.accept(signed_frame(3, tied, u64::MAX)?, tied)?);
    assert!(core.expire(latest)?);
    assert_eq!(core.next_expiry(), Some(u64::MAX));
    assert!(core.expire(u64::MAX)?);
    assert_eq!(core.next_expiry(), None);
    assert_eq!(core.hello_count(), 0);
    Ok(())
}

#[test]
fn learned_append_keeps_configured_and_learned_rotation() -> Result<(), Error> {
    let first = Uri::copy_from(b"https://first.invalid/")?;
    let second = Uri::copy_from(b"https://second.invalid/")?;
    let configured = [
        first.clone(),
        first.clone(),
        second.clone(),
        Uri::copy_from(b"https://third.invalid/")?,
        Uri::copy_from(b"https://fourth.invalid/")?,
    ];
    let mut core = Core::new(
        Limits {
            urls: configured.len(),
            learned: 1,
            ..Limits::default()
        },
        Modes {
            bootstrap: true,
            learning: true,
            ..Modes::default()
        },
        &configured,
        0,
    )?;
    let uri = Uri::copy_from(b"https://learned.invalid/")?;
    let origin = Advertiser {
        source: 9,
        peer: [0x2a; 32],
    };
    let deadline = 60 * SECOND;
    assert!(core.advertise(uri.clone(), origin, true, 3 * SECOND)?);
    assert!(core.learned().next().is_none());
    let candidate = core.next(3 * SECOND, 0, deadline)?.ok_or(Error::NotReady)?;
    assert_eq!(candidate.advertiser, Some(origin));
    let success = DownloadOutcome {
        complete: true,
        verified: 2,
        ..DownloadOutcome::default()
    };
    core.finish(&candidate.job, success, 4 * SECOND)?;
    let learned = core.learned().next().ok_or(Error::NotReady)?;
    assert_eq!(learned.uri.bytes(), uri.bytes());
    assert_eq!(learned.hello_count, 2);
    assert_eq!(learned.times_used, 1);

    for (now, expected) in [(4, first), (5, uri), (7, second)] {
        let fetch = core
            .next(now * SECOND, 0, deadline)?
            .ok_or(Error::NotReady)?;
        assert_eq!(fetch.advertiser, None);
        assert_eq!(fetch.uri.bytes(), expected.bytes());
        core.finish(&fetch.job, success, now * SECOND)?;
    }
    Ok(())
}

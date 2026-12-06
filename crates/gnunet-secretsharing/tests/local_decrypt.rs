//! Local threshold decryption through the allocation-free public API.

use gnunet_secretsharing::{
    Ciphertext, Error, Group, Limits, LocalDecryptJob, Progress, Scalar, Subgroup,
};

#[test]
fn local_decrypt_checks_the_original_key_and_unmasks_zero_or_nonzero_shares() -> Result<(), Error> {
    let group = Group::new()?;
    let limits = Limits {
        units_per_turn: 64,
        ..Limits::default()
    };
    let g = group.generator();
    let identity = Subgroup::identity();
    let cipher = Ciphertext::new(g, g.element());
    let mut one = [0; 128];
    one[127] = 1;

    assert!(matches!(
        LocalDecryptJob::new(
            cipher,
            g.element(),
            identity.element(),
            Scalar::from_bytes(&one)?,
            &group,
            limits,
        ),
        Err(Error::Roster)
    ));
    let mut invalid = LocalDecryptJob::new(
        cipher,
        g.element(),
        g.element(),
        Scalar::zero(),
        &group,
        limits,
    )?;
    for _ in 0..15 {
        assert_eq!(invalid.advance(64), Ok(Progress::Advanced));
    }
    assert_eq!(invalid.advance(64), Err(Error::InvalidProof));
    assert!(matches!(invalid.take_result(), Err(Error::InvalidProof)));

    for (share, key, expected) in [
        (Scalar::from_bytes(&one)?, g, identity),
        (Scalar::zero(), identity, g),
    ] {
        let mut job =
            LocalDecryptJob::new(cipher, key.element(), key.element(), share, &group, limits)?;
        assert!(matches!(job.take_result(), Err(Error::NotReady)));
        for _ in 0..31 {
            assert_eq!(job.advance(64), Ok(Progress::Advanced));
        }
        assert_eq!(job.advance(64), Ok(Progress::Ready));
        assert_eq!(*job.take_result()?.to_bytes(), expected.to_bytes());
        assert!(matches!(job.take_result(), Err(Error::Finished)));
    }

    let mut cancelled = LocalDecryptJob::new(
        cipher,
        identity.element(),
        identity.element(),
        Scalar::zero(),
        &group,
        limits,
    )?;
    assert_eq!(cancelled.advance(1), Ok(Progress::Advanced));
    cancelled.cancel();
    assert_eq!(cancelled.advance(64), Err(Error::Cancelled));
    assert!(matches!(cancelled.take_result(), Err(Error::Cancelled)));
    Ok(())
}

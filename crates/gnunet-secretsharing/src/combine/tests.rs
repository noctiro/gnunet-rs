use super::*;
use crate::{
    EncryptJob, Entropy, LocalShare, LocalShareJob, PartialProver, PartialVerifier, Participant,
};
use alloc::vec;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_types::Error as Fault;
use gnunet_wire::official::secretsharing::DECRYPT_ELEMENT_BYTES;

const LIMITS: Limits = Limits {
    units_per_turn: 64,
    rejections: 8,
    participants: 3,
    retained_bytes: 8 << 10,
};

struct TestScalar(u8);
impl Entropy for TestScalar {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Fault> {
        bytes.fill(0);
        *bytes.last_mut().ok_or(Fault::InvalidInput)? = self.0;
        Ok(())
    }
}

fn complete(mut step: impl FnMut() -> Result<Progress, Error>, turns: usize) -> Result<(), Error> {
    for _ in 0..turns {
        if step()? == Progress::Ready {
            return Ok(());
        }
    }
    Err(Error::NotReady)
}

fn local_share(group: &Group, secret: u8) -> Result<LocalShare, Error> {
    let mut job = LocalShareJob::new(group, LIMITS)?;
    let mut entropy = TestScalar(secret);
    complete(|| job.advance(&mut entropy, LIMITS.units_per_turn), 32)?;
    job.take_result()
}

struct SignedPartial {
    member: Participant,
    bytes: [u8; DECRYPT_ELEMENT_BYTES],
}
impl SignedPartial {
    fn new(
        group: &Group,
        cipher: Ciphertext,
        seed: u8,
        secret: u8,
        index: u16,
    ) -> Result<Self, Error> {
        let key = EddsaPrivateKey::from_seed([seed; 32]);
        let peer = *key.public_key().as_bytes();
        let share = local_share(group, secret)?;
        let sigma = share.commitment();
        let scalar = crate::Scalar::from_bytes(&share.secret().to_bytes())?;
        let member = Participant {
            peer,
            original_index: index,
            sigma,
        };
        let mut prover = PartialProver::new(group, cipher, member, scalar, LIMITS)?;
        let mut entropy = TestScalar(7);
        complete(|| prover.advance(&mut entropy, LIMITS.units_per_turn), 80)?;
        let (bytes, local) = prover.take_signed(&key)?.into_parts();
        let contribution = Self { member, bytes };
        let remote = contribution.verify(group, cipher)?;
        if local.member() != remote.member()
            || local.ciphertext() != remote.ciphertext()
            || local.value() != remote.value()
        {
            return Err(Error::InvalidProof);
        }
        Ok(contribution)
    }

    fn verify(&self, group: &Group, cipher: Ciphertext) -> Result<VerifiedPartial, Error> {
        let element = gnunet_wire::official::secretsharing::SignedElement::decryption(&self.bytes)?;
        let mut verifier = PartialVerifier::new(group, cipher, self.member, &element, LIMITS)?;
        complete(|| verifier.advance(LIMITS.units_per_turn), 128)?;
        verifier.take_result()
    }
}

fn encrypt(group: &Group, message: &[u8; 128]) -> Result<Ciphertext, Error> {
    let mut encrypt = EncryptJob::new(
        group.generator(),
        Plaintext::from_bytes(message),
        group,
        LIMITS,
    )?;
    let mut entropy = TestScalar(4);
    complete(|| encrypt.advance(&mut entropy, LIMITS.units_per_turn), 40)?;
    encrypt.take_result()
}

fn roster(
    members: Vec<Participant>,
    threshold: usize,
    public_key: Subgroup,
) -> Result<Roster, Error> {
    let mut roster = Roster::check(members, threshold, public_key, LIMITS)?;
    complete(|| roster.advance(LIMITS.units_per_turn), 1)?;
    roster.take_result()
}

#[test]
fn a_single_verified_partial_is_bound_to_the_roster_and_its_public_key() -> Result<(), Error> {
    let group = Group::new()?;
    let message = crate::field::encode(&U1024::from_u32(42));
    let cipher = encrypt(&group, &message)?;
    let local = SignedPartial::new(&group, cipher, 1, 1, u16::MAX)?;
    let others = Participant {
        peer: [2; 32],
        original_index: 7,
        sigma: group.generator(),
    };
    let member_rows = || vec![others, local.member];
    let actual = roster(member_rows(), 1, group.generator())?;
    let too_few_members = Limits {
        participants: 1,
        ..LIMITS
    };
    if !matches!(
        CombineJob::new(
            &actual,
            cipher,
            vec![local.verify(&group, cipher)?],
            &group,
            too_few_members
        ),
        Err(Error::Roster)
    ) {
        return Err(Error::Roster);
    }
    let wrong_key = roster(member_rows(), 1, Subgroup::identity())?;
    let mut invalid = CombineJob::new(
        &wrong_key,
        cipher,
        vec![local.verify(&group, cipher)?],
        &group,
        LIMITS,
    )?;
    if invalid.advance(LIMITS.units_per_turn) != Err(Error::InvalidProof) {
        return Err(Error::InvalidProof);
    }

    let mut valid = CombineJob::new_owned(
        actual,
        cipher,
        vec![local.verify(&group, cipher)?],
        &group,
        LIMITS,
    )?;
    // One unmasking power fits this budget; additional interpolation powers do not.
    complete(|| valid.advance(LIMITS.units_per_turn), 24)?;
    if *valid.take_result()?.to_bytes() != message {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

#[test]
fn two_verified_partials_use_their_original_polynomial_indices() -> Result<(), Error> {
    let group = Group::new()?;
    let message = crate::field::encode(&U1024::from_u32(42));
    let cipher = encrypt(&group, &message)?;
    // Original secret polynomial f(x)=1+2*x. x=3 and x=1 map to indices 2 and 0.
    let first = SignedPartial::new(&group, cipher, 1, 7, 2)?;
    let second = SignedPartial::new(&group, cipher, 2, 3, 0)?;
    let actual = roster(vec![first.member, second.member], 2, group.generator())?;
    let mut duplicate = CombineJob::new(
        &actual,
        cipher,
        vec![first.verify(&group, cipher)?, first.verify(&group, cipher)?],
        &group,
        LIMITS,
    )?;
    if duplicate.advance(LIMITS.units_per_turn) != Err(Error::Roster) {
        return Err(Error::Roster);
    }
    let mut valid = CombineJob::new(
        &actual,
        cipher,
        vec![
            second.verify(&group, cipher)?,
            first.verify(&group, cipher)?,
        ],
        &group,
        LIMITS,
    )?;
    complete(|| valid.advance(LIMITS.units_per_turn), 160)?;
    if *valid.take_result()?.to_bytes() != message {
        return Err(Error::InvalidProof);
    }
    Ok(())
}

#[test]
fn a_surplus_proof_is_weighted_and_checked_with_the_rest() -> Result<(), Error> {
    let group = Group::new()?;
    let message = crate::field::encode(&U1024::from_u32(42));
    let cipher = encrypt(&group, &message)?;
    // f(x) = 1 + 2*x at original points 1, 3 and 7.
    let first = SignedPartial::new(&group, cipher, 1, 3, 0)?;
    let second = SignedPartial::new(&group, cipher, 2, 7, 2)?;
    let third = SignedPartial::new(&group, cipher, 3, 15, 6)?;
    let inconsistent = SignedPartial::new(&group, cipher, 3, 16, 6)?;
    for (last, valid) in [(&third, true), (&inconsistent, false)] {
        let roster = roster(
            vec![second.member, last.member, first.member],
            2,
            group.generator(),
        )?;
        let mut job = CombineJob::new_owned(
            roster,
            cipher,
            vec![
                first.verify(&group, cipher)?,
                last.verify(&group, cipher)?,
                second.verify(&group, cipher)?,
            ],
            &group,
            LIMITS,
        )?;
        // A shared inversion fits the work budget; three separate ones do not.
        let completed = complete(|| job.advance(LIMITS.units_per_turn), 144);
        if valid {
            completed?;
            if *job.take_result()?.to_bytes() != message {
                return Err(Error::InvalidProof);
            }
        } else if completed != Err(Error::InvalidProof) {
            return Err(Error::InvalidProof);
        }
    }
    Ok(())
}

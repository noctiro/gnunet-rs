use crate::{
    Ciphertext, Error, Group, Limits, Plaintext, Progress, Roster, Subgroup, VerifiedPartial,
    field::{P, Pow, Pow1, Q, mul},
};
use alloc::vec::Vec;
use crypto_bigint::U1024;
use zeroize::Zeroizing;

enum RosterView<'a> {
    Borrowed(&'a Roster),
    Owned(Roster),
}
impl RosterView<'_> {
    fn as_roster(&self) -> &Roster {
        match self {
            Self::Borrowed(roster) => roster,
            Self::Owned(roster) => roster,
        }
    }
}

enum Phase {
    Associate,
    Denominators,
    InvertProduct,
    NextWeight,
    WeightCommitment,
    WeightPartial,
    Unmask,
    Finished,
}

struct Denominator {
    value: U1024,
    prefix: U1024,
}

// For x_i = original_index + 1, the weight at zero is
// product(x_j) / (x_i * product_{j != i}(x_j - x_i)).
// Prefix products let the reverse pass recover every inverse with one power.
struct Interpolation {
    terms: Vec<Denominator>,
    points: U1024,
    product: U1024,
    row: U1024,
}

impl Interpolation {
    const fn term_count(partials: usize) -> usize {
        if partials > 1 { partials } else { 0 }
    }

    fn new(count: usize) -> Result<Self, Error> {
        let mut terms = Vec::new();
        terms
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            terms,
            points: U1024::ONE,
            product: U1024::ONE,
            row: U1024::ONE,
        })
    }

    fn push(&mut self, point: U1024, group: &Group) {
        let value = *group.mul_q(&self.row, &point);
        self.terms.push(Denominator {
            value,
            prefix: self.product,
        });
        self.points = *group.mul_q(&self.points, &point);
        self.product = *group.mul_q(&self.product, &value);
        self.row = U1024::ONE;
    }

    fn next_weight(&mut self, group: &Group) -> Result<Zeroizing<U1024>, Error> {
        let term = self.terms.pop().ok_or(Error::NotReady)?;
        let inverse = group.mul_q(&self.product, &term.prefix);
        self.product = *group.mul_q(&self.product, &term.value);
        Ok(group.mul_q(&self.points, &inverse))
    }
}

/// Original verified-partial combination. The roster view is immutable and
/// either borrows its original owner or adopts that exact existing owner.
/// Interpolation uses original DKG indices independently of roster positions.
pub struct CombineJob<'a> {
    group: Group,
    roster: RosterView<'a>,
    cipher: Ciphertext,
    partials: Option<Vec<VerifiedPartial>>,
    limits: Limits,
    phase: Phase,
    at: usize,
    other: usize,
    interpolation: Interpolation,
    coefficient: Option<Zeroizing<U1024>>,
    product: Subgroup,
    public_product: Subgroup,
    pow: Option<Pow1>,
    result: Option<Plaintext>,
    failure: Option<Error>,
    taken: bool,
}
impl<'a> CombineJob<'a> {
    /// Interpolation storage to reserve for up to this many proofs. Construction
    /// also checks the actual allocation capacity against the math budget.
    pub fn workspace_bytes(partials: usize) -> Result<usize, Error> {
        Interpolation::term_count(partials)
            .checked_mul(core::mem::size_of::<Denominator>())
            .ok_or(Error::Capacity)
    }

    /// Adopt the actual verified values. Roster and partial allocations together
    /// must fit the selected budget, before any original arithmetic begins.
    pub fn new(
        roster: &'a Roster,
        cipher: Ciphertext,
        partials: Vec<VerifiedPartial>,
        group: &Group,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::with_roster(
            RosterView::Borrowed(roster),
            cipher,
            partials,
            group,
            limits,
        )
    }
    fn with_roster(
        roster: RosterView<'a>,
        cipher: Ciphertext,
        partials: Vec<VerifiedPartial>,
        group: &Group,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let checked = roster.as_roster();
        if partials.len() < checked.threshold()
            || partials.len() > checked.len()
            || checked.len() > limits.participants
        {
            return Err(Error::Roster);
        }
        let base =
            limits.bytes::<VerifiedPartial>(partials.capacity(), checked.retained_bytes()?)?;
        let count = Interpolation::term_count(partials.len());
        limits.bytes::<Denominator>(count, base)?;
        let interpolation = Interpolation::new(count)?;
        limits.bytes::<Denominator>(interpolation.terms.capacity(), base)?;
        Ok(Self {
            group: group.clone(),
            roster,
            cipher,
            partials: Some(partials),
            limits,
            phase: Phase::Associate,
            at: 0,
            other: 0,
            interpolation,
            coefficient: None,
            product: Subgroup::identity(),
            public_product: Subgroup::identity(),
            pow: None,
            result: None,
            failure: None,
            taken: false,
        })
    }
    fn step(&mut self) -> Result<(), Error> {
        let partials = self.partials.as_ref().ok_or(Error::NotReady)?;
        match self.phase {
            Phase::Associate => {
                // Associate every real proof with the same original roster.
                if self.at == partials.len() {
                    if let [partial] = partials.as_slice() {
                        // The one-point Lagrange coefficient is 1. Both products
                        // are already available from the associated proof.
                        return self.begin_unmask(partial.share_commitment(), partial.value());
                    }
                    self.phase = Phase::Denominators;
                    self.at = 0;
                    return Ok(());
                }
                let partial = &partials[self.at];
                if partial.ciphertext() != &self.cipher {
                    return Err(Error::Roster);
                }
                let (_, member) = self
                    .roster
                    .as_roster()
                    .find(partial.peer())
                    .ok_or(Error::Roster)?;
                if member != partial.member() {
                    return Err(Error::Roster);
                }
                self.at += 1;
                Ok(())
            }
            Phase::Denominators => {
                if self.at == partials.len() {
                    self.pow = Some(Pow::new(
                        &self.interpolation.product,
                        &Q.wrapping_sub(&U1024::from_u32(2)),
                        1024,
                        &self.group.q,
                    )?);
                    self.phase = Phase::InvertProduct;
                    return Ok(());
                }
                let point = U1024::from_u32(u32::from(partials[self.at].original_index()) + 1);
                if self.other == partials.len() {
                    self.interpolation.push(point, &self.group);
                    self.at += 1;
                    self.other = 0;
                    return Ok(());
                }
                if self.other != self.at {
                    let x = U1024::from_u32(u32::from(partials[self.other].original_index()) + 1);
                    // Roster admission has already tied each peer to one
                    // unique point. A repeated point is a repeated proof.
                    if x == point {
                        return Err(Error::Roster);
                    }
                    let difference = self.group.sub_q(&x, &point);
                    self.interpolation.row =
                        *self.group.mul_q(&self.interpolation.row, &difference);
                }
                self.other += 1;
                Ok(())
            }
            Phase::InvertProduct => {
                if self.pow.as_mut().ok_or(Error::NotReady)?.step() {
                    self.interpolation.product =
                        *self.pow.take().ok_or(Error::NotReady)?.finish()?;
                    self.phase = Phase::NextWeight;
                }
                Ok(())
            }
            Phase::NextWeight => {
                if self.at == 0 {
                    self.interpolation.terms = Vec::new();
                    return self.begin_unmask(self.public_product, self.product);
                }
                self.at -= 1;
                let coefficient = self.interpolation.next_weight(&self.group)?;
                self.pow = Some(Pow::new(
                    &partials[self.at].share_commitment().0,
                    &coefficient,
                    1024,
                    &self.group.p,
                )?);
                self.coefficient = Some(coefficient);
                self.phase = Phase::WeightCommitment;
                Ok(())
            }
            Phase::WeightCommitment => {
                if self.pow.as_mut().ok_or(Error::NotReady)?.step() {
                    let public = self.pow.take().ok_or(Error::NotReady)?.finish()?;
                    self.public_product =
                        Subgroup(*mul(&self.public_product.0, &public, &self.group.p));
                    let coefficient = self.coefficient.take().ok_or(Error::NotReady)?;
                    self.pow = Some(Pow::new(
                        &partials[self.at].value().0,
                        &coefficient,
                        1024,
                        &self.group.p,
                    )?);
                    self.phase = Phase::WeightPartial;
                }
                Ok(())
            }
            Phase::WeightPartial => {
                if self.pow.as_mut().ok_or(Error::NotReady)?.step() {
                    let partial = self.pow.take().ok_or(Error::NotReady)?.finish()?;
                    self.product = Subgroup(*mul(&self.product.0, &partial, &self.group.p));
                    self.phase = Phase::NextWeight;
                }
                Ok(())
            }
            Phase::Unmask => {
                if self.pow.as_mut().ok_or(Error::NotReady)?.step() {
                    let inverse = self.pow.take().ok_or(Error::NotReady)?.finish()?;
                    let value = mul(&self.cipher.c2.0, &inverse, &self.group.p);
                    self.result = Some(Plaintext(value));
                    self.partials = None;
                    self.phase = Phase::Finished;
                }
                Ok(())
            }
            Phase::Finished => Err(Error::NotReady),
        }
    }
    fn begin_unmask(&mut self, public: Subgroup, product: Subgroup) -> Result<(), Error> {
        if public != self.roster.as_roster().public_key() {
            return Err(Error::InvalidProof);
        }
        self.pow = Some(Pow::new(
            &product.0,
            &P.wrapping_sub(&U1024::from_u32(2)),
            1024,
            &self.group.p,
        )?);
        self.phase = Phase::Unmask;
        Ok(())
    }
    fn fail(&mut self, e: Error) -> Error {
        let e = *self.failure.get_or_insert(e);
        self.partials = None;
        self.coefficient = None;
        self.pow = None;
        self.interpolation.terms = Vec::new();
        self.result = None;
        e
    }
    /// Advance bounded association, field arithmetic, or exponentiation steps.
    /// Inversion of the public denominator product and final decryption mask
    /// use cooperative exponentiation under the fixed primes q and p.
    pub fn advance(&mut self, units: u16) -> Result<Progress, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        if self.taken {
            return Err(Error::Finished);
        }
        if self.result.is_some() {
            return Ok(Progress::Ready);
        }
        let count = match self.limits.units(units) {
            Ok(n) => n,
            Err(e) => return Err(self.fail(e)),
        };
        for _ in 0..count {
            if let Err(e) = self.step() {
                return Err(self.fail(e));
            }
            if self.result.is_some() {
                return Ok(Progress::Ready);
            }
        }
        Ok(Progress::Advanced)
    }
    /// Consume the actually combined original Zp plaintext once, preserving0.
    pub fn take_result(&mut self) -> Result<Plaintext, Error> {
        if let Some(e) = self.failure {
            return Err(e);
        }
        let out = self.result.take().ok_or(if self.taken {
            Error::Finished
        } else {
            Error::NotReady
        })?;
        self.taken = true;
        Ok(out)
    }
    /// Retire original interpolation work/result without a false success.
    pub fn cancel(&mut self) {
        if !self.taken {
            self.fail(Error::Cancelled);
        }
    }
    /// Actual roster, proof-vector and interpolation allocation capacities.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        let base = self.limits.bytes::<VerifiedPartial>(
            self.partials.as_ref().map_or(0, Vec::capacity),
            self.roster.as_roster().retained_bytes()?,
        )?;
        self.limits
            .bytes::<Denominator>(self.interpolation.terms.capacity(), base)
    }
}

impl CombineJob<'static> {
    /// Adopt the same already checked original roster without cloning,
    /// rebuilding or changing its threshold/indices/sigmas. This permits a
    /// caller-driven native owner to retain the actual job without self-reference.
    /// The same constructor checks, budget and arithmetic as `new` apply;
    /// `retained_bytes` counts this original roster allocation exactly once.
    pub fn new_owned(
        roster: Roster,
        cipher: Ciphertext,
        partials: Vec<VerifiedPartial>,
        group: &Group,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::with_roster(RosterView::Owned(roster), cipher, partials, group, limits)
    }
}

#[cfg(test)]
mod tests;

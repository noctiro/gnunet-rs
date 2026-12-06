use super::{Ciphertext, Plaintext};
use crate::{
    Element, Error, Group, Limits, Progress, Scalar, Subgroup,
    field::{G, Params, Pow, Pow1, Q, mul},
};
use core::{fmt, mem};
use crypto_bigint::CtEq;
use zeroize::Zeroizing;

#[expect(
    clippy::large_enum_variant,
    reason = "Retain the zeroizing scalar inline until its commitment is verified"
)]
enum Phase {
    Check {
        key: Element,
        share: Scalar,
        c1: Subgroup,
    },
    Unmask,
}

#[expect(
    clippy::large_enum_variant,
    reason = "Only one fixed-width arithmetic state is live and the owner needs no heap"
)]
enum Stage {
    Working { phase: Phase, power: Pow1 },
    Ready(Plaintext),
    Failed(Error),
    Taken,
}

/// Verify and decrypt a single participant's threshold-one share without entropy or allocation.
pub struct LocalDecryptJob {
    limits: Limits,
    params: Params,
    c2: Element,
    stage: Stage,
}

impl fmt::Debug for LocalDecryptJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let stage = match self.stage {
            Stage::Working {
                phase: Phase::Check { .. },
                ..
            } => "checking",
            Stage::Working {
                phase: Phase::Unmask,
                ..
            } => "unmasking",
            Stage::Ready(_) => "ready",
            Stage::Failed(_) => "failed",
            Stage::Taken => "taken",
        };
        f.debug_struct("LocalDecryptJob")
            .field("stage", &stage)
            .finish_non_exhaustive()
    }
}

impl LocalDecryptJob {
    /// Take a checked ciphertext and the original secret and public values of one share.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Roster`] if the public key and the row commitment differ. The
    /// scalar is checked against that key incrementally by [`Self::advance`].
    pub fn new(
        cipher: Ciphertext,
        public_key: Element,
        commitment: Element,
        share: Scalar,
        group: &Group,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if public_key != commitment {
            return Err(Error::Roster);
        }
        let power = Pow::new(&G, &share.0, 1024, &group.p)?;
        Ok(Self {
            limits,
            params: group.p,
            c2: cipher.c2(),
            stage: Stage::Working {
                phase: Phase::Check {
                    key: public_key,
                    share,
                    c1: cipher.c1(),
                },
                power,
            },
        })
    }

    /// Advance at most `units` exponent bits; reject a scalar that does not match the key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidProof`] when the original scalar fails the commitment
    /// check, or the stored terminal error if work has already failed or been cancelled.
    pub fn advance(&mut self, units: u16) -> Result<Progress, Error> {
        match self.stage {
            Stage::Ready(_) => return Ok(Progress::Ready),
            Stage::Failed(error) => return Err(error),
            Stage::Taken => return Err(Error::Finished),
            Stage::Working { .. } => {}
        }
        let result = self.advance_work(units);
        if let Err(error) = result {
            self.stage = Stage::Failed(error);
        }
        result
    }

    fn advance_work(&mut self, units: u16) -> Result<Progress, Error> {
        for _ in 0..self.limits.units(units)? {
            let Stage::Working { power, .. } = &mut self.stage else {
                return Err(Error::NotReady);
            };
            if !power.step() {
                continue;
            }
            let Stage::Working { phase, power } = mem::replace(&mut self.stage, Stage::Taken)
            else {
                return Err(Error::NotReady);
            };
            let value = power.finish()?;
            match phase {
                Phase::Check { key, share, c1 } => {
                    // Equality with g^share proves membership of both equal public values.
                    if !bool::from(value.ct_eq(&key.0)) {
                        return Err(Error::InvalidProof);
                    }
                    // A checked c1 has c1^q = 1, so this also handles share zero.
                    let inverse = Zeroizing::new(Q.wrapping_sub(&share.0));
                    let power = Pow::new(&c1.0, &inverse, 1024, &self.params)?;
                    self.stage = Stage::Working {
                        phase: Phase::Unmask,
                        power,
                    };
                }
                Phase::Unmask => {
                    self.stage = Stage::Ready(Plaintext(mul(&self.c2.0, &value, &self.params)));
                    return Ok(Progress::Ready);
                }
            }
        }
        Ok(Progress::Advanced)
    }

    /// Move out the checked, zeroizing plaintext once.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotReady`] before completion, [`Error::Finished`] after the
    /// result was taken, or the stored terminal error on failure.
    pub fn take_result(&mut self) -> Result<Plaintext, Error> {
        match self.stage {
            Stage::Working { .. } => Err(Error::NotReady),
            Stage::Failed(error) => Err(error),
            Stage::Taken => Err(Error::Finished),
            Stage::Ready(_) => {
                let Stage::Ready(out) = mem::replace(&mut self.stage, Stage::Taken) else {
                    return Err(Error::NotReady);
                };
                Ok(out)
            }
        }
    }

    /// Erase the active scalar and power or untaken plaintext, preserving any first failure.
    pub fn cancel(&mut self) {
        if !matches!(self.stage, Stage::Failed(_) | Stage::Taken) {
            self.stage = Stage::Failed(Error::Cancelled);
        }
    }
}

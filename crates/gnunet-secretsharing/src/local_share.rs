use crate::{
    Entropy, Error, Group, Limits, Progress, Scalar, Subgroup,
    field::{G, Params, Pow, Pow1, Sampler},
};
use core::mem;

/// A locally sampled degree-zero share and its corresponding public commitment.
/// Only [`LocalShareJob`] can construct it. It carries no peer or consensus authority.
pub struct LocalShare {
    secret: Scalar,
    commitment: Subgroup,
}
impl LocalShare {
    /// Borrow the original owned scalar for an explicit private export.
    #[must_use]
    pub const fn secret(&self) -> &Scalar {
        &self.secret
    }

    /// The computed group commitment, also the threshold-one public key.
    #[must_use]
    pub const fn commitment(&self) -> Subgroup {
        self.commitment
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "The fixed-width arithmetic owner needs no heap and only one stage is live"
)]
enum Stage {
    Sampling { sampler: Sampler, params: Params },
    Committing { secret: Scalar, power: Pow1 },
    Ready(LocalShare),
    Failed(Error),
    Taken,
}

/// Generate a single participant's share with bounded entropy draws and power
/// steps. The same scalar is retained until its commitment is complete. Neither
/// polynomial storage nor validation of externally supplied contributions is needed.
pub struct LocalShareJob {
    limits: Limits,
    stage: Stage,
}
impl LocalShareJob {
    /// Start a new local share job without drawing entropy or allocating memory.
    pub fn new(group: &Group, limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            stage: Stage::Sampling {
                sampler: Sampler::new(limits),
                params: group.p,
            },
        })
    }

    /// Advance up to `units` rejection draws or fixed-width exponent bits.
    pub fn advance(&mut self, entropy: &mut impl Entropy, units: u16) -> Result<Progress, Error> {
        match self.stage {
            Stage::Ready(_) => return Ok(Progress::Ready),
            Stage::Failed(error) => return Err(error),
            Stage::Taken => return Err(Error::Finished),
            _ => {}
        }
        let result = self.advance_active(entropy, units);
        if let Err(error) = result {
            self.stage = Stage::Failed(error);
        }
        result
    }

    fn advance_active(
        &mut self,
        entropy: &mut impl Entropy,
        units: u16,
    ) -> Result<Progress, Error> {
        for _ in 0..self.limits.units(units)? {
            match &mut self.stage {
                Stage::Sampling { sampler, params } => {
                    if let Some(secret) = sampler.step(entropy)? {
                        let power = Pow::new(&G, &secret.0, 1024, params)?;
                        self.stage = Stage::Committing { secret, power };
                    }
                }
                Stage::Committing { power, .. } => {
                    if power.step() {
                        let Stage::Committing { secret, power } =
                            mem::replace(&mut self.stage, Stage::Taken)
                        else {
                            return Err(Error::NotReady);
                        };
                        let commitment = Subgroup(*power.finish()?);
                        self.stage = Stage::Ready(LocalShare { secret, commitment });
                        return Ok(Progress::Ready);
                    }
                }
                _ => return Err(Error::NotReady),
            }
        }
        Ok(Progress::Advanced)
    }

    /// Move out the completed pair exactly once.
    pub fn take_result(&mut self) -> Result<LocalShare, Error> {
        match self.stage {
            Stage::Ready(_) => {}
            Stage::Failed(error) => return Err(error),
            Stage::Taken => return Err(Error::Finished),
            _ => return Err(Error::NotReady),
        }
        let Stage::Ready(share) = mem::replace(&mut self.stage, Stage::Taken) else {
            return Err(Error::NotReady);
        };
        Ok(share)
    }

    /// Erase unfinished or untaken material while preserving the first error.
    pub fn cancel(&mut self) {
        if !matches!(self.stage, Stage::Failed(_) | Stage::Taken) {
            self.stage = Stage::Failed(Error::Cancelled);
        }
    }
}

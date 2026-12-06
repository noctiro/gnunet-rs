use crate::{Error, Outcome, Progress, Request};
use gnunet_secretsharing as math;
use gnunet_service_runtime::clock::{AbsoluteTime, Deadline, DeadlineGuard};
use gnunet_types::Error as Fault;
use gnunet_wire::official::secretsharing::CIPHERTEXT_BYTES;
use std::{
    future::Future,
    mem::{replace, size_of},
    pin::Pin,
    task::{Context, Poll},
};

struct Material {
    public: math::Element,
    commitment: math::Element,
    scalar: math::Scalar,
}

enum Stage {
    Checking {
        cipher: math::CiphertextCheck,
        material: Material,
    },
    Decrypting(math::LocalDecryptJob),
    Waiting {
        plaintext: math::Plaintext,
        start_wait: Option<Deadline>,
    },
    Delivered,
}

pub(super) struct Local {
    group: math::Group,
    limits: math::Limits,
    stage: Stage,
}

impl Local {
    pub(super) const TIMER_BYTES: usize = size_of::<tokio::time::Sleep>();

    pub(super) fn new(
        request: Request,
        ciphertext: &[u8; CIPHERTEXT_BYTES],
        limits: math::Limits,
    ) -> Result<Self, Error> {
        let share = request.share()?;
        let material = Material {
            public: math::Element::from_bytes(share.public_key()?)?,
            commitment: math::Element::from_bytes(
                share.sigma(request.local)?.ok_or(Fault::Malformed)?,
            )?,
            scalar: math::Scalar::from_bytes(share.secret()?)?,
        };
        let group = math::Group::new()?;
        let cipher = math::CiphertextCheck::new(ciphertext, &group, limits)?;
        Ok(Self {
            group,
            limits,
            stage: Stage::Checking { cipher, material },
        })
    }

    fn poll_start(
        cx: &mut Context<'_>,
        guard: &DeadlineGuard,
        start: u64,
        wait: &mut Option<Deadline>,
    ) -> Poll<Result<(), Error>> {
        // A completed waiter can race with a wall clock rollback. Re-arm the
        // original target once and require a fresh sample before publishing.
        for _ in 0..2 {
            if guard.check()? >= start {
                return Poll::Ready(Ok(()));
            }
            if wait.is_none() {
                *wait = Some(Deadline::at(
                    guard.clock().clone(),
                    AbsoluteTime::from_micros(start),
                )?);
            }
            std::task::ready!(Pin::new(wait.as_mut().ok_or(Fault::NotReady)?).poll(cx))?;
            *wait = None;
        }
        if guard.check()? >= start {
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(Fault::TimeUncertain.into()))
        }
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        guard: &DeadlineGuard,
        start: u64,
    ) -> Poll<Result<Progress, Error>> {
        let units = self.limits.units_per_turn;
        match &mut self.stage {
            Stage::Checking { cipher, .. } => {
                if cipher.advance(units)? == math::Progress::Ready {
                    let Stage::Checking {
                        mut cipher,
                        material,
                    } = replace(&mut self.stage, Stage::Delivered)
                    else {
                        return Poll::Ready(Err(Fault::NotReady.into()));
                    };
                    self.stage = Stage::Decrypting(math::LocalDecryptJob::new(
                        cipher.take_result()?,
                        material.public,
                        material.commitment,
                        material.scalar,
                        &self.group,
                        self.limits,
                    )?);
                }
            }
            Stage::Decrypting(job) => {
                if job.advance(units)? == math::Progress::Ready {
                    self.stage = Stage::Waiting {
                        plaintext: job.take_result()?,
                        start_wait: None,
                    };
                }
            }
            Stage::Waiting { start_wait, .. } => {
                std::task::ready!(Self::poll_start(cx, guard, start, start_wait))?;
                let Stage::Waiting { plaintext, .. } = replace(&mut self.stage, Stage::Delivered)
                else {
                    return Poll::Ready(Err(Fault::NotReady.into()));
                };
                return Poll::Ready(Ok(Progress::Done(Outcome::Decrypted(plaintext))));
            }
            Stage::Delivered => return Poll::Ready(Err(Fault::Closed.into())),
        }
        Poll::Ready(Ok(Progress::Activity))
    }
}

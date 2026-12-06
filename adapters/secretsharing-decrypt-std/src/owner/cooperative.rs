use crate::{Error, Limits, Progress, Report, Request, types::FixedSource};
use gnunet_consensus_client_host as consensus;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_secretsharing::{
    self as math, CombineJob, MembershipJob, PartialProver, PartialVerifier, Participant, Roster,
    RosterBuilder, RosterCheck, Scalar, Subgroup, VerifiedPartial,
};
use gnunet_service_runtime::clock::DeadlineGuard;
use gnunet_types::Error as Fault;
use gnunet_wire::official::secretsharing::{self as ipc, SignedElement};
use std::{
    mem::{replace, size_of},
    sync::Arc,
    task::{Context, Poll},
};

#[derive(Default)]
struct Random {
    error: Option<getrandom::Error>,
}
impl math::Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Fault> {
        if self.error.is_some() {
            out.fill(0);
            return Err(Fault::EntropyUnavailable);
        }
        getrandom::fill(out).map_err(|e| {
            out.fill(0);
            self.error = Some(e);
            Fault::EntropyUnavailable
        })
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Cipher,
    Public,
    Members,
    Roster,
    Prove,
    Sign,
    QueueContribution,
    QueueConclusion,
    Receive,
    Combine,
}

#[expect(
    clippy::large_enum_variant,
    reason = "The cooperative owner already has separately accounted storage for its active client"
)]
enum Source {
    Waiting(FixedSource),
    Active(consensus::Client),
    Retired,
}

struct Verifying {
    job: PartialVerifier,
    position: usize,
}

/// Verified contributions in receipt order, indexed for admission by original
/// wire roster position. Polynomial indices need not be dense.
struct Contributions {
    values: Vec<VerifiedPartial>,
    present: [u64; ipc::MAX_DECRYPT_PARTICIPANTS.div_ceil(Self::WORD_BITS)],
}

impl Contributions {
    const WORD_BITS: usize = u64::BITS as usize;

    fn with_capacity(count: usize) -> Result<Self, Fault> {
        if count > ipc::MAX_DECRYPT_PARTICIPANTS {
            return Err(Fault::Capacity);
        }
        let mut values = Vec::new();
        values
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        Ok(Self {
            values,
            present: [0; ipc::MAX_DECRYPT_PARTICIPANTS.div_ceil(Self::WORD_BITS)],
        })
    }

    fn mask(position: usize) -> (usize, u64) {
        (
            position / Self::WORD_BITS,
            1 << (position % Self::WORD_BITS),
        )
    }

    fn contains(&self, position: usize) -> Result<bool, Fault> {
        let (word, mask) = Self::mask(position);
        Ok(self.present.get(word).ok_or(Fault::Conflict)? & mask != 0)
    }

    fn len(&self) -> usize {
        self.values.len()
    }

    fn capacity(&self) -> usize {
        self.values.capacity()
    }

    fn take(&mut self) -> Vec<VerifiedPartial> {
        self.present.fill(0);
        std::mem::take(&mut self.values)
    }

    fn accept(&mut self, position: usize, partial: VerifiedPartial) -> Result<usize, Fault> {
        let (word, mask) = Self::mask(position);
        let present = self.present.get_mut(word).ok_or(Fault::Conflict)?;
        if *present & mask != 0 {
            return Err(Fault::Conflict);
        }
        if self.values.len() == self.values.capacity() {
            return Err(Fault::Capacity);
        }
        self.values.push(partial);
        *present |= mask;
        Ok(self.values.len())
    }
}

pub(super) struct Cooperative {
    signer: Option<Arc<EddsaPrivateKey>>,
    source: Source,
    limits: Limits,
    consensus_epoch: Option<consensus::Epoch>,
    request: Option<Request>,
    local: usize,
    count: usize,
    group: math::Group,
    cipher: Option<math::Ciphertext>,
    cipher_check: Option<math::CiphertextCheck>,
    member_check: Option<MembershipJob>,
    public: Option<Subgroup>,
    roster_builder: Option<RosterBuilder>,
    member_at: usize,
    roster_check: Option<RosterCheck>,
    roster: Option<Roster>,
    prover: Option<PartialProver>,
    signed: Option<[u8; ipc::DECRYPT_ELEMENT_BYTES]>,
    verifying: Option<Verifying>,
    held: Option<consensus::Observation>,
    contributions: Contributions,
    insert: Option<consensus::InsertId>,
    combining: Option<CombineJob<'static>>,
    phase: Phase,
    random: Random,
    turn: bool,
    reservation: usize,
    combine_bytes: usize,
}

impl Cooperative {
    pub(super) fn new(
        request: Request,
        endpoint: FixedSource,
        signer: Arc<EddsaPrivateKey>,
        ciphertext: &[u8; ipc::CIPHERTEXT_BYTES],
        limits: Limits,
        available_bytes: usize,
    ) -> Result<Self, Error> {
        let count = request.count;
        let local = request.local;
        let fixed = size_of::<Self>()
            .checked_add(endpoint.bytes)
            .and_then(|n| n.checked_add(endpoint.limits.retained_bytes))
            .and_then(|n| n.checked_add(endpoint.limits.frame_bytes))
            .ok_or(Fault::Overflow)?;
        let interpolation_bytes = CombineJob::workspace_bytes(count)?;
        let combine_bytes = |roster_bytes: usize, partials: usize| {
            partials
                .checked_mul(size_of::<VerifiedPartial>())
                .and_then(|bytes| bytes.checked_add(roster_bytes))
                .and_then(|n| n.checked_add(interpolation_bytes))
                .ok_or(Fault::Overflow)
        };
        let base = fixed
            .checked_add(request.retained_bytes())
            .ok_or(Fault::Overflow)?;
        let reserve = |combine_bytes| {
            let total = base.checked_add(combine_bytes).ok_or(Fault::Overflow)?;
            if total > available_bytes || combine_bytes > limits.math.retained_bytes {
                return Err(Fault::Capacity);
            }
            Ok(total)
        };
        reserve(combine_bytes(RosterBuilder::storage_bytes(count)?, count)?)?;
        let roster_builder = RosterBuilder::with_capacity(count, limits.math)?;
        let contributions = Contributions::with_capacity(count)?;
        let combine_bytes =
            combine_bytes(roster_builder.retained_bytes()?, contributions.capacity())?;
        let reservation = reserve(combine_bytes)?;
        let group = math::Group::new()?;
        let cipher_check = math::CiphertextCheck::new(ciphertext, &group, limits.math)?;
        Ok(Self {
            signer: Some(signer),
            source: Source::Waiting(endpoint),
            limits,
            consensus_epoch: None,
            request: Some(request),
            local,
            count,
            group,
            cipher: None,
            cipher_check: Some(cipher_check),
            member_check: None,
            public: None,
            roster_builder: Some(roster_builder),
            member_at: 0,
            roster_check: None,
            roster: None,
            prover: None,
            signed: None,
            verifying: None,
            held: None,
            contributions,
            insert: None,
            combining: None,
            phase: Phase::Cipher,
            random: Random::default(),
            turn: false,
            reservation,
            combine_bytes,
        })
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.reservation
    }

    pub(super) fn close(&mut self, report: &mut Report) {
        if let Source::Active(mut consensus) = replace(&mut self.source, Source::Retired) {
            report.consensus_loss.get_or_insert(consensus.close());
        }
    }

    fn begin_consensus(&mut self, guard: &DeadlineGuard, report: &Report) -> Result<(), Error> {
        let Source::Waiting(endpoint) = replace(&mut self.source, Source::Retired) else {
            return Err(Fault::NotReady.into());
        };
        let roster = self.roster.as_ref().ok_or(Fault::NotReady)?;
        self.source = Source::Active(consensus::Client::with_peers(
            endpoint.endpoint,
            consensus::JoinHeader {
                session: report.session,
                start: report.start,
                deadline: report.deadline,
            },
            roster.peers(),
            endpoint.limits,
            guard.bounds(),
        )?);
        Ok(())
    }

    fn consensus(&mut self) -> Result<&mut consensus::Client, Error> {
        match &mut self.source {
            Source::Active(client) => Ok(client),
            _ => Err(Fault::NotReady.into()),
        }
    }

    fn checked_member(&self, index: usize) -> Result<Participant, Error> {
        self.roster
            .as_ref()
            .ok_or(Fault::NotReady)?
            .get(index)
            .ok_or_else(|| Fault::Malformed.into())
    }
    fn math_step(
        &mut self,
        guard: &DeadlineGuard,
        report: &mut Report,
    ) -> Result<Option<Progress>, Error> {
        let units = self.limits.math.units_per_turn;
        match self.phase {
            Phase::Cipher => {
                let job = self.cipher_check.as_mut().ok_or(Fault::NotReady)?;
                if job.advance(units)? == math::Progress::Ready {
                    self.cipher = Some(job.take_result()?);
                    self.cipher_check = None;
                    let public = *self
                        .request
                        .as_ref()
                        .ok_or(Fault::NotReady)?
                        .share()?
                        .public_key()?;
                    self.member_check = Some(MembershipJob::new(
                        math::Element::from_bytes(&public)?,
                        &self.group,
                        self.limits.math,
                    )?);
                    self.phase = Phase::Public;
                }
            }
            Phase::Public => {
                let job = self.member_check.as_mut().ok_or(Fault::NotReady)?;
                if job.advance(units)? == math::Progress::Ready {
                    self.public = Some(job.take_result()?);
                    self.member_check = None;
                    self.phase = Phase::Members;
                }
            }
            Phase::Members => {
                if self.member_at == self.count {
                    let request = self.request.as_ref().ok_or(Fault::NotReady)?;
                    let builder = self.roster_builder.take().ok_or(Fault::NotReady)?;
                    self.roster_check = Some(builder.check(
                        usize::from(request.threshold()),
                        self.public.ok_or(Fault::NotReady)?,
                    )?);
                    self.phase = Phase::Roster;
                } else {
                    if self.member_check.is_none() {
                        let sigma = *self
                            .request
                            .as_ref()
                            .ok_or(Fault::NotReady)?
                            .share()?
                            .sigma(self.member_at)?
                            .ok_or(Fault::Malformed)?;
                        self.member_check = Some(MembershipJob::new(
                            math::Element::from_bytes(&sigma)?,
                            &self.group,
                            self.limits.math,
                        )?);
                    }
                    let job = self.member_check.as_mut().ok_or(Fault::NotReady)?;
                    if job.advance(units)? == math::Progress::Ready {
                        let sigma = job.take_result()?;
                        self.member_check = None;
                        let request = self.request.as_ref().ok_or(Fault::NotReady)?;
                        let share = request.share()?;
                        let peer = *share.peer(self.member_at)?.ok_or(Fault::Malformed)?;
                        let original_index = share
                            .original_index(self.member_at, request.order)?
                            .ok_or(Fault::Malformed)?;
                        self.roster_builder
                            .as_mut()
                            .ok_or(Fault::NotReady)?
                            .push(Participant {
                                peer,
                                original_index,
                                sigma,
                            })?;
                        self.member_at += 1;
                    }
                }
            }
            Phase::Roster => {
                let check = self.roster_check.as_mut().ok_or(Fault::NotReady)?;
                if check.advance(units)? == math::Progress::Ready {
                    self.roster = Some(check.take_result()?);
                    self.roster_check = None;
                    let local = self.checked_member(self.local)?;
                    let secret = Scalar::from_bytes(
                        self.request
                            .as_ref()
                            .ok_or(Fault::NotReady)?
                            .share()?
                            .secret()?,
                    )?;
                    self.prover = Some(PartialProver::new(
                        &self.group,
                        self.cipher.ok_or(Fault::NotReady)?,
                        local,
                        secret,
                        self.limits.math,
                    )?);
                    self.request = None;
                    self.phase = Phase::Prove;
                }
            }
            Phase::Prove => {
                let job = self.prover.as_mut().ok_or(Fault::NotReady)?;
                if job.advance(&mut self.random, units)? == math::Progress::Ready {
                    self.phase = Phase::Sign;
                }
            }
            Phase::Sign => {
                let signer = self.signer.take().ok_or(Fault::NotReady)?;
                let mut prover = self.prover.take().ok_or(Fault::NotReady)?;
                let (bytes, partial) = prover.take_signed(&signer)?.into_parts();
                self.signed = Some(bytes);
                report.signed = true;
                report.verified = self.contributions.accept(self.local, partial)?;
                self.begin_consensus(guard, report)?;
                self.phase = Phase::QueueContribution;
            }
            Phase::QueueContribution => {
                let Source::Active(consensus) = &mut self.source else {
                    return Err(Fault::NotReady.into());
                };
                let bytes = self.signed.as_ref().ok_or(Fault::NotReady)?;
                match consensus.insert(0, bytes) {
                    Ok(insert) => {
                        self.insert = Some(insert);
                        self.signed = None;
                        // Queue admission can create TX work after TX was polled.
                        // Report activity even if CONCLUDE must wait for space.
                        self.phase = Phase::QueueConclusion;
                    }
                    Err(consensus::Error::Protocol(Fault::WouldBlock)) => return Ok(None),
                    Err(error) => return Err(error.into()),
                }
            }
            Phase::QueueConclusion => match self.consensus()?.conclude() {
                Ok(()) => self.phase = Phase::Receive,
                Err(consensus::Error::Protocol(Fault::WouldBlock)) => return Ok(None),
                Err(error) => return Err(error.into()),
            },
            Phase::Receive => {
                if let Some(verifying) = &mut self.verifying {
                    match verifying.job.advance(units) {
                        Ok(math::Progress::Ready) => {
                            let partial = verifying.job.take_result()?;
                            report.verified =
                                self.contributions.accept(verifying.position, partial)?;
                            self.verifying = None;
                        }
                        Ok(math::Progress::Advanced) => {}
                        Err(error) if Self::invalid(error) => {
                            let position = verifying.position;
                            self.verifying = None;
                            let peer = self.checked_member(position)?.peer;
                            return Self::reject(report, Some(peer), error).map(Some);
                        }
                        Err(error) => return Err(error.into()),
                    }
                } else if let Some(observation) = self.held.take() {
                    return self.observation(report, observation).map(Some);
                } else if report.consensus_done {
                    if report.contribution.is_none() || !report.conclude_written {
                        return Err(Fault::NotReady.into());
                    }
                    let roster = self.roster.as_ref().ok_or(Fault::NotReady)?;
                    if self.contributions.len() < roster.threshold() {
                        return Ok(Some(Progress::Done(crate::Outcome::InsufficientQuorum)));
                    }
                    self.begin_combine()?;
                } else {
                    return Ok(None);
                }
            }
            Phase::Combine => {
                let job = self.combining.as_mut().ok_or(Fault::NotReady)?;
                if job.advance(units)? == math::Progress::Ready {
                    let plaintext = self
                        .combining
                        .as_mut()
                        .ok_or(Fault::NotReady)?
                        .take_result()?;
                    return Ok(Some(Progress::Done(crate::Outcome::Decrypted(plaintext))));
                }
            }
        }
        Ok(Some(Progress::Activity))
    }
    fn begin_combine(&mut self) -> Result<(), Error> {
        let roster = self.roster.take().ok_or(Fault::NotReady)?;
        let limits = math::Limits {
            retained_bytes: self.combine_bytes,
            ..self.limits.math
        };
        self.combining = Some(CombineJob::new_owned(
            roster,
            self.cipher.ok_or(Fault::NotReady)?,
            self.contributions.take(),
            &self.group,
            limits,
        )?);
        self.phase = Phase::Combine;
        Ok(())
    }
    fn invalid(error: math::Error) -> bool {
        matches!(
            error,
            math::Error::InvalidInput
                | math::Error::InvalidProof
                | math::Error::Roster
                | math::Error::Source(
                    Fault::Authentication
                        | Fault::Malformed
                        | Fault::Truncated
                        | Fault::Unsupported
                )
        )
    }
    fn reject(
        report: &mut Report,
        peer: Option<[u8; 32]>,
        reason: math::Error,
    ) -> Result<Progress, Error> {
        report.rejected = report.rejected.checked_add(1).ok_or(Fault::Overflow)?;
        Ok(Progress::Rejected { peer, reason })
    }
    fn observation(
        &mut self,
        report: &mut Report,
        observation: consensus::Observation,
    ) -> Result<Progress, Error> {
        if self.consensus_epoch.as_ref() != Some(observation.epoch()) {
            return Err(Fault::StaleGeneration.into());
        }
        let (element_type, data) = observation.element();
        if element_type != 0 || data.len() != ipc::DECRYPT_ELEMENT_BYTES {
            return Self::reject(report, None, math::Error::InvalidInput);
        }
        let bytes: &[u8; ipc::DECRYPT_ELEMENT_BYTES] =
            data.try_into().map_err(|_| Fault::Malformed)?;
        let element = match SignedElement::decryption(bytes) {
            Ok(value) => value,
            Err(error) => return Self::reject(report, None, math::Error::Source(error)),
        };
        let peer = element.peer()?;
        let roster = self.roster.as_ref().ok_or(Fault::NotReady)?;
        let Some((position, member)) = roster.find(peer) else {
            return Self::reject(report, Some(*peer), math::Error::Roster);
        };
        if self.contributions.contains(position)? {
            return Self::reject(report, Some(*peer), math::Error::Roster);
        }
        match PartialVerifier::new(
            &self.group,
            self.cipher.ok_or(Fault::NotReady)?,
            *member,
            &element,
            self.limits.math,
        ) {
            Ok(job) => {
                self.verifying = Some(Verifying { job, position });
                Ok(Progress::Activity)
            }
            Err(error) if Self::invalid(error) => Self::reject(report, Some(*peer), error),
            Err(error) => Err(error.into()),
        }
    }
    fn consensus_step(
        &mut self,
        cx: &mut Context<'_>,
        report: &mut Report,
    ) -> Result<Option<Progress>, Error> {
        let Source::Active(consensus) = &mut self.source else {
            return Ok(None);
        };
        // This native guard runs before any new source IO and physically closes
        // first if its original child deadline has already expired.
        if let Some(loss) = consensus.poll_native_guard(cx) {
            self.source = Source::Retired;
            report.consensus_loss = Some(loss);
            return Err(Fault::Deadline.into());
        }
        // A held 523 pauses reception. INSERT must still be able to drain to
        // make queue space for CONCLUDE, which precedes processing the 523.
        let progress = if self.held.is_some() {
            consensus.poll_transmit(cx)
        } else {
            consensus.poll_progress(cx)
        };
        let event = match progress {
            Poll::Pending => return Ok(None),
            Poll::Ready(event) => event?,
        };
        match event {
            consensus::Progress::Attached(epoch) => {
                if self.consensus_epoch.as_ref().is_some_and(|e| e != &epoch) {
                    return Err(Fault::StaleGeneration.into());
                }
                self.consensus_epoch = Some(epoch);
            }
            consensus::Progress::Written(receipt) => {
                if self.consensus_epoch.as_ref() != Some(&receipt.epoch) {
                    return Err(Fault::StaleGeneration.into());
                }
                match &receipt.kind {
                    consensus::Kind::Insert(id) => {
                        if Some(id) != self.insert.as_ref() {
                            return Err(Fault::StaleGeneration.into());
                        }
                        report.contribution = Some(receipt);
                        return Ok(Some(Progress::ContributionWritten));
                    }
                    consensus::Kind::Conclude => report.conclude_written = true,
                    consensus::Kind::Join => {}
                }
            }
            consensus::Progress::Element(observation) => {
                if self.held.is_some() {
                    return Err(Fault::Conflict.into());
                }
                if self.consensus_epoch.as_ref() != Some(observation.epoch()) {
                    return Err(Fault::StaleGeneration.into());
                }
                self.held = Some(observation);
            }
            consensus::Progress::Done { epoch, .. } => {
                if self.consensus_epoch.as_ref() != Some(&epoch)
                    || report.contribution.is_none()
                    || !report.conclude_written
                {
                    return Err(Fault::Malformed.into());
                }
                self.source = Source::Retired;
                report.consensus_done = true;
                return Ok(Some(Progress::ConsensusDone));
            }
            consensus::Progress::Lost(loss) => {
                self.source = Source::Retired;
                report.consensus_loss = Some(loss);
                return Err(Fault::Unavailable.into());
            }
            consensus::Progress::Retry(error) => {
                report.consensus_retry.get_or_insert(error);
            }
            consensus::Progress::Activity => {}
        }
        Ok(Some(Progress::Activity))
    }
    pub(super) fn step(
        &mut self,
        cx: &mut Context<'_>,
        guard: &DeadlineGuard,
        report: &mut Report,
    ) -> Result<Option<Progress>, Error> {
        self.turn = !self.turn;
        for class in 0..2 {
            if class != 0 {
                guard.check()?;
            }
            let result = if (class == 0) == self.turn {
                self.math_step(guard, report)
            } else {
                self.consensus_step(cx, report)
            };
            match result {
                Ok(Some(progress)) => return Ok(Some(progress)),
                Ok(None) => {}
                Err(error) => {
                    if let Some(entropy) = self.random.error.take() {
                        report.entropy_error.get_or_insert(entropy);
                    }
                    return Err(error);
                }
            }
        }
        Ok(None)
    }
}

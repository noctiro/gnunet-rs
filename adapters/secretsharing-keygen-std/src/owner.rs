mod work;
use work::{Material, Work};

use crate::{
    Bounds, CompletedRound1, Error, Limits, PeerCommitment, Progress, Rejection, Report, Request,
    Sources, Transcript,
};
use gnunet_consensus_client_host as consensus;
use gnunet_eddsa::{EddsaPrivateKey, EddsaSignature};
use gnunet_paillier as paillier;
use gnunet_secretsharing::{self as math, CommitmentJob, PolynomialGenerator};
use gnunet_service_runtime::clock::{Alarm, RuntimeClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    Frame,
    consensus::Join,
    secretsharing::{self as ipc, SignedElement},
};
use std::{
    future::poll_fn,
    mem::size_of,
    sync::Arc,
    task::{Context, Poll},
};
#[derive(Default)]
pub(crate) struct Random {
    pub(crate) error: Option<getrandom::Error>,
}
impl math::Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Fault> {
        if self.error.is_some() {
            out.fill(0);
            return Err(Fault::EntropyUnavailable);
        }
        getrandom::fill(out).map_err(|error| {
            out.fill(0);
            self.error = Some(error);
            Fault::EntropyUnavailable
        })
    }
}
/// Actual original780 Round1 owner, not a complete DKG/782 service. Polling uses
/// the real original sources and existing bounded arithmetic jobs; no worker,
/// alternate protocol, fake acknowledgement or mutation replay is introduced.
pub struct Round1 {
    sources: Option<Sources>,
    consensus: Option<consensus::Client>,
    clock: Arc<dyn RuntimeClock>,
    alarm: Alarm,
    limits: Limits,
    consensus_epoch: Option<consensus::Epoch>,
    session: [u8; 64],
    start: u64,
    deadline: u64,
    threshold: usize,
    roster: Vec<[u8; 32]>,
    rows: Vec<Option<PeerCommitment>>,
    local: usize,
    group: math::Group,
    work: Work,
    // INSERT write observations can arrive after Work has advanced to Receive.
    insert: Option<consensus::InsertId>,
    random: Random,
    closed: bool,
    turn: bool,
    fixed_reservation: usize,
    report: Option<Report>,
}
enum CommitmentAdmission {
    Accepted,
    Rejected {
        peer: Option<[u8; 32]>,
        reason: Rejection,
    },
}
#[derive(Clone, Copy)]
enum CommitmentOrigin {
    Own,
    Consensus,
}
/// Encode the signer's own peer identity and sign the complete purpose 21 region.
fn sign_commitment(
    signer: &EddsaPrivateKey,
    modulus: &[u8; 256],
    hash: &[u8; 64],
) -> Result<([u8; ipc::COMMIT_BYTES], EddsaSignature), Error> {
    let mut bytes = [0; ipc::COMMIT_BYTES];
    ipc::CommitmentFields {
        signature: &[0; 64],
        peer: signer.public_key().as_bytes(),
        paillier_key: modulus,
        commitment: hash,
    }
    .encode(&mut bytes)?;
    let region = SignedElement::commitment(&bytes)?;
    let signature = signer.sign(ipc::DKG1_PURPOSE, region.signed_bytes())?;
    bytes[..64].copy_from_slice(signature.as_bytes());
    Ok((bytes, signature))
}
// This is the actual Round1 admission path, independent of native source polling.
// A row is owned only after its signature and modulus both pass. Official C
// overwrites an earlier commitment after another valid signature; keeping the
// first complete row avoids callback-order replacement without treating the
// SID-less signed region as an equivocation certificate or revoking that row.
fn admit_commitment(
    roster: &[[u8; 32]],
    rows: &mut [Option<PeerCommitment>],
    local: usize,
    origin: CommitmentOrigin,
    element_type: u16,
    bytes: &[u8],
) -> Result<CommitmentAdmission, Error> {
    if rows.len() != roster.len() || local >= roster.len() {
        return Err(Fault::Stale.into());
    }
    let rejected = |peer, reason| Ok(CommitmentAdmission::Rejected { peer, reason });
    if element_type != 0 {
        return rejected(None, Rejection::Shape(Fault::Unsupported));
    }
    let fields = match SignedElement::commitment(bytes) {
        Ok(fields) => fields,
        Err(error) => return rejected(None, Rejection::Shape(error)),
    };
    let peer = *fields.peer()?;
    let index = match roster.binary_search(&peer) {
        Ok(index) => index,
        Err(_) => return rejected(Some(peer), Rejection::Foreign),
    };
    match origin {
        // Public CONSENSUS does not echo locally inserted elements. An old
        // signed local statement has no SID and cannot choose the new local
        // ephemeral modulus before the actual signing/INSERT path does so.
        CommitmentOrigin::Consensus if index == local => {
            return rejected(Some(peer), Rejection::LocalStatement);
        }
        CommitmentOrigin::Own if index != local => return Err(Fault::Authentication.into()),
        _ => {}
    }
    let public = gnunet_eddsa::EddsaPublicKey::from_bytes(peer);
    let signature = gnunet_eddsa::EddsaSignature::from_bytes(*fields.signature()?);
    if let Err(error) = public.verify(ipc::DKG1_PURPOSE, fields.signed_bytes(), &signature) {
        return rejected(Some(peer), Rejection::Signature(error));
    }
    if rows[index].is_some() {
        return rejected(Some(peer), Rejection::Duplicate);
    }
    let key = match paillier::PublicKey::from_bytes(fields.paillier_key()?) {
        Ok(key) => key,
        Err(error) => return rejected(Some(peer), Rejection::Modulus(error)),
    };
    rows[index] = Some(PeerCommitment {
        bytes: bytes.try_into().map_err(|_| Fault::Malformed)?,
        key,
    });
    Ok(CommitmentAdmission::Accepted)
}
fn record_commitment(
    report: &mut Report,
    admission: CommitmentAdmission,
) -> Result<Option<Progress>, Error> {
    let (peer, reason) = match admission {
        CommitmentAdmission::Accepted => {
            report.verified = report.verified.checked_add(1).ok_or(Fault::Overflow)?;
            return Ok(None);
        }
        CommitmentAdmission::Rejected { peer, reason } => (peer, reason),
    };
    report.rejected = report.rejected.checked_add(1).ok_or(Fault::Overflow)?;
    Ok(Some(Progress::Rejected { peer, reason }))
}
impl Round1 {
    /// Freeze the roster and prepare the official first CONSENSUS round for the
    /// configured peer key. Construction does not draw entropy or perform I/O.
    pub fn new(
        sources: Sources,
        request: Request,
        limits: Limits,
        original: Bounds,
    ) -> Result<Self, Error> {
        limits.validate()?;
        // Standalone request admission may have used a larger frame budget.
        if request.bytes.capacity() > limits.frame_bytes {
            return Err(Fault::Capacity.into());
        }
        let clock = sources.consensus.clock();
        original.check_native()?;
        let expires =
            gnunet_types::AbsoluteTime::from_micros(original.expires().min(request.deadline));
        let bounds = Bounds::until(clock.as_ref(), expires)?.capped_by(original);
        let consensus_bytes = sources
            .consensus
            .fixed_endpoint_storage_bytes()?
            .ok_or(Fault::NotReady)?;
        let fixed_reservation = size_of::<Self>()
            .checked_add(size_of::<EddsaPrivateKey>() + 2 * size_of::<usize>())
            .and_then(|n| n.checked_add(consensus_bytes))
            .and_then(|n| n.checked_add(limits.consensus.retained_bytes))
            .and_then(|n| n.checked_add(limits.consensus.frame_bytes.checked_mul(2)?))
            .ok_or(Fault::Overflow)?;
        let local_peer = *sources.signer.public_key().as_bytes();
        let ipc::Request::Generate(generate) =
            ipc::Request::decode(Frame::decode(&request.bytes)?)?
        else {
            return Err(Fault::Malformed.into());
        };
        let peers = generate.peers.as_chunks::<32>().0;
        let count = crate::admission::normalized_count(peers, &local_peer)?;
        if count > limits.peers {
            return Err(Fault::Capacity.into());
        }
        let admit = |roster: usize, rows: usize| -> Result<(), Error> {
            let bytes = fixed_reservation
                .checked_add(request.bytes.capacity())
                .and_then(|n| n.checked_add(limits.math.retained_bytes))
                .and_then(|n| n.checked_add(roster.checked_mul(size_of::<[u8; 32]>())?))
                .and_then(|n| n.checked_add(rows.checked_mul(size_of::<Option<PeerCommitment>>())?))
                .ok_or(Fault::Overflow)?;
            if bytes > limits.retained_bytes {
                return Err(Fault::Capacity.into());
            }
            Ok(())
        };
        admit(count, count)?;
        let mut roster = Vec::new();
        roster
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        admit(roster.capacity(), count)?;
        let local = crate::admission::normalize_reserved(
            &mut roster,
            peers,
            &local_peer,
            request.threshold,
            limits.peers,
        )?;
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).map_err(|_| Fault::Capacity)?;
        admit(roster.capacity(), rows.capacity())?;
        rows.resize_with(count, || None);
        let Request {
            bytes,
            session,
            start,
            deadline,
            threshold,
        } = request;
        drop(bytes);
        let consensus = consensus::Client::new(
            sources.consensus.duplicate()?,
            Join {
                session,
                start,
                deadline,
                peers: &roster,
            },
            limits.consensus,
            bounds,
        )?;
        let group = math::Group::new()?;
        let work = Work::Keygen(paillier::Keygen::new(limits.paillier)?);
        bounds.check(clock.as_ref())?;
        Ok(Self {
            sources: Some(sources),
            consensus: Some(consensus),
            clock,
            alarm: Alarm::new(bounds),
            limits,
            consensus_epoch: None,
            session,
            start,
            deadline,
            threshold,
            roster,
            rows,
            local,
            group,
            work,
            insert: None,
            random: Random::default(),
            closed: false,
            turn: false,
            fixed_reservation,
            report: Some(Report {
                identity: Some(local_peer),
                ..Report::default()
            }),
        })
    }
    fn facts(&mut self) -> Result<&mut Report, Error> {
        self.report.as_mut().ok_or_else(|| Fault::Closed.into())
    }
    /// Actual original canonical/native bounds, never renewed by retries.
    pub const fn bounds(&self) -> Bounds {
        self.alarm.bounds()
    }
    /// Borrow original source facts without cloning error/secret material.
    pub fn report(&self) -> Option<&Report> {
        self.report.as_ref()
    }
    /// Actual owner vector/job capacities plus finite native reservation.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        let mut n = self
            .fixed_reservation
            .checked_add(
                self.roster
                    .capacity()
                    .checked_mul(size_of::<[u8; 32]>())
                    .ok_or(Fault::Overflow)?,
            )
            .and_then(|n| {
                n.checked_add(
                    self.rows
                        .capacity()
                        .checked_mul(size_of::<Option<PeerCommitment>>())?,
                )
            })
            .ok_or(Fault::Overflow)?;
        let work = self.work.retained_bytes()?;
        n = n.checked_add(work).ok_or(Fault::Overflow)?;
        Ok(n)
    }
    fn account(&self) -> Result<(), Error> {
        if self.retained_bytes()? > self.limits.retained_bytes {
            Err(Fault::Capacity.into())
        } else {
            Ok(())
        }
    }
    fn guard(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if self.alarm.poll_expired(cx) {
            return Err(Fault::Deadline.into());
        }
        self.account()?;
        self.bounds().check(self.clock.as_ref())?;
        Ok(())
    }
    fn erase(&mut self) {
        self.work.cancel();
        self.sources = None;
        self.roster = Vec::new();
        self.rows = Vec::new();
    }
    fn retire_consensus(&mut self) {
        if let Some(mut client) = self.consensus.take() {
            let loss = client.close();
            if let Some(report) = &mut self.report {
                report.consensus_loss.get_or_insert(loss);
            }
        }
    }
    fn retire(&mut self) {
        if self.closed {
            return;
        }
        self.retire_consensus();
        self.closed = true;
        self.alarm = Alarm::new(self.bounds());
        self.erase();
    }
    /// Physically retire original sources, retain their independent facts and
    /// erase owned secret work. No cancellation ACK or final share is invented.
    pub fn close(&mut self) -> Option<Report> {
        if !self.closed
            && let Some(report) = &mut self.report
        {
            report.cancelled = true;
        }
        self.retire();
        self.report.take()
    }
    /// Transfer facts only after the original sources really retired.
    pub fn take_report(&mut self) -> Option<Report> {
        if self.closed {
            self.report.take()
        } else {
            None
        }
    }
    fn failed(&mut self, error: Error) -> Poll<Result<Progress, Error>> {
        if let Some(error) = self.random.error.take()
            && let Some(report) = &mut self.report
        {
            report.entropy_error.get_or_insert(error);
        }
        self.retire();
        Poll::Ready(Err(error))
    }
    fn accept(&mut self, element_type: u16, bytes: &[u8]) -> Result<Option<Progress>, Error> {
        let admission = admit_commitment(
            &self.roster,
            &mut self.rows,
            self.local,
            CommitmentOrigin::Consensus,
            element_type,
            bytes,
        )?;
        record_commitment(self.facts()?, admission)
    }
    fn finish(&mut self) -> Result<Progress, Error> {
        let report = self.report.as_ref().ok_or(Fault::NotReady)?;
        if !report.consensus_done || !report.conclude_written || report.contribution.is_none() {
            return Err(Fault::NotReady.into());
        }
        if report.verified < self.threshold || self.rows.get(self.local).is_none_or(Option::is_none)
        {
            return Err(math::Error::Roster.into());
        }
        if report.signature.is_none()
            || self
                .consensus_epoch
                .as_ref()
                .is_none_or(consensus::Epoch::live)
        {
            return Err(Fault::NotReady.into());
        }
        let Material {
            polynomial,
            coefficients,
            keypair,
        } = self.work.take_material()?;
        let transcript = Transcript {
            bounds: self.bounds(),
            clock: self.clock.clone(),
            session: self.session,
            start: self.start,
            deadline: self.deadline,
            threshold: self.threshold,
            local: self.local,
            roster: std::mem::take(&mut self.roster),
            commitments: std::mem::take(&mut self.rows),
            polynomial,
            coefficients,
            keypair,
        };
        let Sources { signer, consensus } = self.sources.take().ok_or(Fault::Closed)?;
        let mut report = self.report.take().ok_or(Fault::Closed)?;
        report.completed = true;
        self.closed = true;
        self.alarm = Alarm::new(self.bounds());
        self.erase();
        Ok(Progress::Complete(CompletedRound1 {
            transcript,
            signer,
            consensus,
            report,
        }))
    }
    fn insert_step(&mut self, cx: &mut Context<'_>) -> Result<Option<Progress>, Error> {
        self.guard(cx)?;
        let Work::Insert { bytes, .. } = &self.work else {
            return Err(Fault::NotReady.into());
        };
        let client = self.consensus.as_mut().ok_or(Fault::NotReady)?;
        if self.insert.is_none() {
            match client.insert(0, bytes) {
                Ok(insert) => self.insert = Some(insert),
                Err(consensus::Error::Protocol(Fault::WouldBlock)) => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        }
        match client.conclude() {
            Ok(()) => {
                let Work::Insert { material, .. } = std::mem::replace(&mut self.work, Work::Closed)
                else {
                    return Err(Fault::NotReady.into());
                };
                self.work = Work::Receive(material);
            }
            Err(consensus::Error::Protocol(Fault::WouldBlock)) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        self.account()?;
        Ok(Some(Progress::Activity))
    }
    fn math_step(&mut self, cx: &mut Context<'_>) -> Result<Option<Progress>, Error> {
        // Advance each real cursor in place. Moving the large Work is restricted
        // to actual stage transitions, never one move per mathematical budget.
        match &mut self.work {
            Work::Keygen(job) => {
                if job.advance(&mut self.random, self.limits.paillier.units_per_turn)?
                    == paillier::Progress::Ready
                {
                    let keypair = job.take_result()?;
                    let job = PolynomialGenerator::new(self.threshold, self.limits.math)?;
                    self.work = Work::Polynomial { keypair, job };
                }
            }
            Work::Polynomial { job, .. } => {
                if job.advance(&mut self.random, self.limits.math.units_per_turn)?
                    == math::Progress::Ready
                {
                    let polynomial = job.take_result()?;
                    let job = CommitmentJob::new_owned(polynomial, &self.group)?;
                    let Work::Polynomial { keypair, .. } =
                        std::mem::replace(&mut self.work, Work::Closed)
                    else {
                        return Err(Fault::NotReady.into());
                    };
                    self.work = Work::Commitments { keypair, job };
                }
            }
            Work::Commitments { job, .. } => {
                if job.advance(self.limits.math.units_per_turn)? == math::Progress::Ready {
                    let Work::Commitments { keypair, job } =
                        std::mem::replace(&mut self.work, Work::Closed)
                    else {
                        return Err(Fault::NotReady.into());
                    };
                    // This consuming API owns the sole original polynomial. On
                    // refusal its local owners drop; failed() retires CONSENSUS.
                    let (polynomial, coefficients) = job.take_owned_result()?;
                    self.work = Work::Unsigned(Material {
                        keypair,
                        polynomial,
                        coefficients,
                    });
                }
            }
            Work::Unsigned(material) => {
                let key = material.keypair.public_key().to_bytes();
                let hash = material.coefficients.presecret_hash()?;
                self.guard(cx)?;
                let signer = &self.sources.as_ref().ok_or(Fault::Closed)?.signer;
                let (bytes, signature) = sign_commitment(signer, &key, &hash)?;
                self.facts()?.signature = Some(signature);
                let admission = admit_commitment(
                    &self.roster,
                    &mut self.rows,
                    self.local,
                    CommitmentOrigin::Own,
                    0,
                    &bytes,
                )?;
                if let Some(Progress::Rejected { reason, .. }) =
                    record_commitment(self.facts()?, admission)?
                {
                    return Err(Error::LocalCommitment(reason));
                }
                let Work::Unsigned(material) = std::mem::replace(&mut self.work, Work::Closed)
                else {
                    return Err(Fault::NotReady.into());
                };
                self.work = Work::Insert { material, bytes };
            }
            Work::Insert { .. } => return self.insert_step(cx),
            Work::Receive(_) => {
                if self.report.as_ref().is_some_and(|r| r.consensus_done) {
                    return self.finish().map(Some);
                }
                return Ok(None);
            }
            Work::Closed => return Ok(None),
        }
        self.account()?;
        Ok(Some(Progress::Activity))
    }
    fn consensus_step(&mut self, cx: &mut Context<'_>) -> Result<Option<Progress>, Error> {
        if self.consensus.is_none() {
            return Ok(None);
        }
        self.guard(cx)?;
        let client = self.consensus.as_mut().ok_or(Fault::NotReady)?;
        if let Some(loss) = client.poll_native_guard(cx) {
            self.consensus = None;
            self.facts()?.consensus_loss = Some(loss);
            return Err(Fault::Deadline.into());
        }
        let event = match client.poll_progress(cx) {
            Poll::Pending => return Ok(None),
            Poll::Ready(event) => event?,
        };
        match event {
            consensus::Progress::Attached(epoch) => {
                if self
                    .consensus_epoch
                    .as_ref()
                    .is_some_and(|old| old != &epoch)
                {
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
                        if self.insert.as_ref() != Some(id) {
                            return Err(Fault::StaleGeneration.into());
                        }
                        self.facts()?.contribution = Some(receipt);
                        return Ok(Some(Progress::ContributionWritten));
                    }
                    consensus::Kind::Conclude => self.facts()?.conclude_written = true,
                    consensus::Kind::Join => {}
                }
            }
            consensus::Progress::Element(observation) => {
                if self.consensus_epoch.as_ref() != Some(observation.epoch()) {
                    return Err(Fault::StaleGeneration.into());
                }
                let (element_type, data) = observation.element();
                if let Some(progress) = self.accept(element_type, data)? {
                    return Ok(Some(progress));
                }
            }
            consensus::Progress::Done { epoch, .. } => {
                if self.consensus_epoch.as_ref() != Some(&epoch)
                    || !self
                        .report
                        .as_ref()
                        .is_some_and(|r| r.contribution.is_some() && r.conclude_written)
                {
                    return Err(Fault::Malformed.into());
                }
                self.consensus = None;
                self.facts()?.consensus_done = true;
                return Ok(Some(Progress::ConsensusDone));
            }
            consensus::Progress::Lost(loss) => {
                self.consensus = None;
                self.facts()?.consensus_loss = Some(loss);
                return Err(Fault::Unavailable.into());
            }
            consensus::Progress::Retry(error) => {
                self.facts()?.consensus_retry.get_or_insert(error);
            }
            consensus::Progress::Activity => {}
        }
        Ok(Some(Progress::Activity))
    }
    /// Alternate bounded arithmetic and CONSENSUS progress on the same operation.
    pub fn poll_progress(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        self.turn = !self.turn;
        for class in 0..2 {
            if let Err(error) = self.guard(cx) {
                return self.failed(error);
            }
            let outcome = if (class == 0) == self.turn {
                self.math_step(cx)
            } else {
                self.consensus_step(cx)
            };
            match outcome {
                Ok(Some(progress)) => return Poll::Ready(Ok(progress)),
                Ok(None) => {}
                Err(error) => return self.failed(error),
            }
        }
        Poll::Pending
    }
    /// Cancel-safe observation future; dropping it preserves every original
    /// mathematical/source cursor. Explicit close retires the CONSENSUS connection.
    pub async fn progress(&mut self) -> Result<Progress, Error> {
        tokio::task::yield_now().await;
        poll_fn(|cx| self.poll_progress(cx)).await
    }
}
impl Drop for Round1 {
    fn drop(&mut self) {
        self.retire();
    }
}

#[cfg(test)]
mod commitment_tests {
    use super::*;
    fn signed(
        key: &gnunet_eddsa::EddsaPrivateKey,
        modulus: [u8; 256],
        marker: u8,
    ) -> Result<[u8; ipc::COMMIT_BYTES], Error> {
        sign_commitment(key, &modulus, &[marker; 64]).map(|(bytes, _)| bytes)
    }
    fn modulus() -> [u8; 256] {
        let mut modulus = [0; 256];
        modulus[0] = 0x80;
        modulus[255] = 3;
        modulus
    }
    fn check(value: bool) -> Result<(), Error> {
        if value {
            Ok(())
        } else {
            Err(Fault::Conflict.into())
        }
    }
    struct Context {
        roster: [[u8; 32]; 2],
        local: usize,
        dealer: usize,
    }
    impl Context {
        fn new(remote: &gnunet_eddsa::EddsaPrivateKey) -> Result<Self, Error> {
            let local = *gnunet_eddsa::EddsaPrivateKey::from_seed([0; 32])
                .public_key()
                .as_bytes();
            let dealer = *remote.public_key().as_bytes();
            let mut roster = [local, dealer];
            roster.sort_unstable();
            Ok(Self {
                local: roster.binary_search(&local).map_err(|_| Fault::Stale)?,
                dealer: roster.binary_search(&dealer).map_err(|_| Fault::Stale)?,
                roster,
            })
        }
        fn admit(
            &self,
            rows: &mut [Option<PeerCommitment>],
            bytes: &[u8],
        ) -> Result<CommitmentAdmission, Error> {
            admit_commitment(
                &self.roster,
                rows,
                self.local,
                CommitmentOrigin::Consensus,
                0,
                bytes,
            )
        }
    }
    #[test]
    fn configured_signer_binds_own_commitment_to_its_roster_slot() -> Result<(), Error> {
        let signer = EddsaPrivateKey::from_seed([0; 32]);
        let other = EddsaPrivateKey::from_seed([7; 32]);
        let context = Context::new(&other)?;
        let modulus = modulus();
        let commitment = [45; 64];
        let (bytes, signature) = sign_commitment(&signer, &modulus, &commitment)?;
        let fields = SignedElement::commitment(&bytes)?;
        check(
            fields.peer()? == signer.public_key().as_bytes()
                && fields.signature()? == signature.as_bytes()
                && fields.paillier_key()? == &modulus
                && fields.commitment_hash()? == &commitment,
        )?;
        let mut rows = [None, None];
        let (foreign, _) = sign_commitment(&other, &modulus, &commitment)?;
        check(matches!(
            admit_commitment(
                &context.roster,
                &mut rows,
                context.local,
                CommitmentOrigin::Own,
                0,
                &foreign
            ),
            Err(Error::Protocol(Fault::Authentication))
        ))?;
        check(matches!(
            admit_commitment(
                &context.roster,
                &mut rows,
                context.local,
                CommitmentOrigin::Own,
                0,
                &bytes
            )?,
            CommitmentAdmission::Accepted
        ))?;
        check(
            rows[context.local]
                .as_ref()
                .is_some_and(|row| row.bytes == bytes)
                && rows[context.dealer].is_none(),
        )
    }
    #[test]
    fn signed_invalid_modulus_does_not_reserve_the_peer_before_a_valid_commitment()
    -> Result<(), Error> {
        let key = gnunet_eddsa::EddsaPrivateKey::from_seed([7; 32]);
        let context = Context::new(&key)?;
        let invalid = signed(&key, [0; 256], 2)?;
        let valid = signed(&key, modulus(), 1)?;
        let mut rows = [None, None];
        let mut report = Report::default();
        let rejected = record_commitment(&mut report, context.admit(&mut rows, &invalid)?)?;
        check(matches!(
            rejected,
            Some(Progress::Rejected {
                reason: Rejection::Modulus(_),
                ..
            })
        ))?;
        check(rows[context.dealer].is_none() && report.verified == 0 && report.rejected == 1)?;
        check(record_commitment(&mut report, context.admit(&mut rows, &valid)?)?.is_none())?;
        check(
            rows[context.dealer]
                .as_ref()
                .is_some_and(|row| row.bytes == valid),
        )?;
        check(report.verified == 1 && report.rejected == 1)
    }
    #[test]
    fn first_valid_commitment_survives_later_different_signed_inputs() -> Result<(), Error> {
        let key = gnunet_eddsa::EddsaPrivateKey::from_seed([8; 32]);
        let context = Context::new(&key)?;
        let first = signed(&key, modulus(), 1)?;
        let later_valid = signed(&key, modulus(), 2)?;
        let later_invalid = signed(&key, [0; 256], 3)?;
        let mut rows = [None, None];
        let mut report = Report::default();
        check(record_commitment(&mut report, context.admit(&mut rows, &first)?)?.is_none())?;
        for bytes in [&later_valid, &later_invalid, &first] {
            let rejected = record_commitment(&mut report, context.admit(&mut rows, bytes)?)?;
            check(matches!(
                rejected,
                Some(Progress::Rejected {
                    reason: Rejection::Duplicate,
                    ..
                })
            ))?;
            check(
                rows[context.dealer]
                    .as_ref()
                    .is_some_and(|row| row.bytes == first),
            )?;
            check(report.verified == 1)?;
        }
        check(report.rejected == 3)
    }
    #[test]
    fn unauthenticated_input_does_not_poison_or_replace_the_original_row() -> Result<(), Error> {
        let key = gnunet_eddsa::EddsaPrivateKey::from_seed([9; 32]);
        let context = Context::new(&key)?;
        let valid = signed(&key, modulus(), 1)?;
        let mut forged = signed(&key, modulus(), 2)?;
        forged[0] ^= 1;
        let mut rows = [None, None];
        for populated in [false, true] {
            if populated {
                check(matches!(
                    context.admit(&mut rows, &valid)?,
                    CommitmentAdmission::Accepted
                ))?;
            }
            check(matches!(
                context.admit(&mut rows, &forged)?,
                CommitmentAdmission::Rejected {
                    reason: Rejection::Signature(_),
                    ..
                }
            ))?;
            check(if populated {
                rows[context.dealer]
                    .as_ref()
                    .is_some_and(|row| row.bytes == valid)
            } else {
                rows[context.dealer].is_none()
            })?;
        }
        Ok(())
    }
    #[test]
    fn remote_local_statements_cannot_preempt_or_replace_the_real_own_path() -> Result<(), Error> {
        let remote = gnunet_eddsa::EddsaPrivateKey::from_seed([10; 32]);
        let context = Context::new(&remote)?;
        let key = gnunet_eddsa::EddsaPrivateKey::from_seed([0; 32]);
        let old = signed(&key, modulus(), 1)?;
        let own = signed(&key, modulus(), 2)?;
        let mut rows = [None, None];
        let mut report = Report::default();
        let rejected = record_commitment(&mut report, context.admit(&mut rows, &old)?)?;
        check(matches!(
            rejected,
            Some(Progress::Rejected {
                reason: Rejection::LocalStatement,
                ..
            })
        ))?;
        check(rows[context.local].is_none() && report.verified == 0)?;
        let accepted = admit_commitment(
            &context.roster,
            &mut rows,
            context.local,
            CommitmentOrigin::Own,
            0,
            &own,
        )?;
        check(record_commitment(&mut report, accepted)?.is_none())?;
        for bytes in [&old, &own] {
            let rejected = record_commitment(&mut report, context.admit(&mut rows, bytes)?)?;
            check(matches!(
                rejected,
                Some(Progress::Rejected {
                    reason: Rejection::LocalStatement,
                    ..
                })
            ))?;
            check(
                rows[context.local]
                    .as_ref()
                    .is_some_and(|row| row.bytes == own),
            )?;
            check(report.verified == 1)?;
        }
        check(report.rejected == 3)
    }
}

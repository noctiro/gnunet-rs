//! Recorded DHT paths for CADET: publish the local HELLO and look up destinations.
use crate::{
    node::{Discovery, DiscoveryStatus},
    time::Timebase,
};
use gnunet_client_host::EndpointSource;
use gnunet_dht::routing::peer_key;
use gnunet_dht_client_host::{self as dht, Action, Cancel, Event, GetId, Progress};
use gnunet_hello::{AbsoluteTime, SignatureProfile, Workspace};
use gnunet_pils::client::Announcement;
use gnunet_types::{BlockType, Error as Fault, MonoInstant};
use gnunet_wire::official::dht::{Path as RecordedPath, RouteOptions};
use std::{
    error::Error,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

// The DHT HELLO plugin derives the SHA-512 peer key. The zero-extended key
// in C CADET is rejected by the official DHT P2P PUT key check.
const HELLO: u32 = BlockType::DHT_HELLO.0;
const RECORD_ROUTE: u32 = RouteOptions::RECORD_ROUTE.bits() as u32;
const HELLO_OPTIONS: u32 = RECORD_ROUTE | RouteOptions::DEMULTIPLEX_EVERYWHERE.bits() as u32;
const PATHS_PER_GET: usize = 3;
const PATH_STEPS: usize = 2 * PATHS_PER_GET;
type Result<T> = std::result::Result<T, Box<dyn Error>>;
mod freshness;
#[cfg(test)]
mod profile_tests;
mod publication;
use freshness::Freshness;

pub(super) struct Policy {
    pub maximum: usize,
    pub path_peers: usize,
    pub replication: u32,
    pub announce_interval: Duration,
    pub write_timeout: Duration,
    pub signature_profile: SignatureProfile,
}
struct Candidate {
    path: Vec<[u8; 32]>,
    expires: AbsoluteTime,
    attempted: bool,
}
struct Paths<S> {
    entries: [Option<(Candidate, S)>; PATHS_PER_GET],
    replace: usize,
}
impl<S> Paths<S> {
    fn new() -> Self {
        Self {
            entries: std::array::from_fn(|_| None),
            replace: 0,
        }
    }

    fn insert(&mut self, path: Candidate, source: S, clock: &Freshness) -> bool {
        let first_hop = path.path.get(1);
        if let Some((old, old_source)) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|(old, _)| old.path.get(1) == first_hop)
        {
            if old.path == path.path {
                // A replay or a shorter proof cannot cut an existing lease.
                // A renewal keeps the route storage and its attempt history.
                if path.expires <= old.expires {
                    return false;
                }
                old.expires = path.expires;
            } else {
                *old = path;
            }
            *old_source = source;
            return true;
        }
        // Preserve alternate first hops independently. When all slots are live,
        // rotate the replacement so an old unreachable hop cannot reserve space.
        let index = (0..PATHS_PER_GET)
            .map(|offset| (self.replace + offset) % PATHS_PER_GET)
            .find(|index| {
                self.entries[*index]
                    .as_ref()
                    .is_none_or(|(old, _)| !clock.is_live(old.expires))
            })
            .unwrap_or(self.replace);
        self.entries[index] = Some((path, source));
        self.replace = (index + 1) % PATHS_PER_GET;
        true
    }

    fn next_after(
        &mut self,
        first: usize,
        clock: &Freshness,
        limit: MonoInstant,
        expired: &mut u64,
    ) -> Option<(usize, &Candidate, MonoInstant)> {
        // Try every fresh alternative before returning again to an exact
        // previously attempted path. A recovered first hop can still be useful.
        let (step, deadline) = (first..PATH_STEPS).find_map(|step| {
            let entry = &mut self.entries[step % PATHS_PER_GET];
            let (path, _) = entry.as_ref()?;
            let Some(deadline) = clock.deadline(path.expires, limit) else {
                *entry = None;
                *expired = expired.saturating_add(1);
                return None;
            };
            (path.attempted == (step >= PATHS_PER_GET)).then_some((step, deadline))
        })?;
        self.entries[step % PATHS_PER_GET]
            .as_ref()
            .map(|(path, _)| (step, path, deadline))
    }
}
struct Job<'dht, 'node, 'app> {
    original: Discovery<'node, 'app>,
    get: GetId<'dht>,
    key: [u8; 64],
    hard: Instant,
    attempt_micros: u64,
    phase: JobPhase,
    clock: Freshness,
    paths: Paths<dht::Epoch<'dht>>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum JobPhase {
    Searching,
    Opening,
    Stopping,
}
#[derive(Debug, Default)]
pub(super) struct Report<'dht> {
    pub started: u64,
    pub stop_requested: u64,
    pub stop_unissued: u64,
    pub stop_written: u64,
    pub stopped_by_retirement: u64,
    pub admitted_paths: u64,
    pub rejected_paths: u64,
    pub expired_searches: u64,
    pub source_losses: u64,
    pub first_loss: Option<Arc<dht::LossCause>>,
    pub last_epoch: Option<dht::Epoch<'dht>>,
    pub last_loss: Option<Arc<dht::LossCause>>,
    pub retry_attempts: u64,
    pub first_retry: Option<Arc<std::io::Error>>,
    pub last_rejection: Option<Fault>,
    pub last_candidate_source: Option<dht::Epoch<'dht>>,
    pub last_admitted_source: Option<dht::Epoch<'dht>>,
    announcements: publication::Report,
    pub closed: bool,
}
pub(super) struct Path<'a, 'node, 'app> {
    pub original: Discovery<'node, 'app>,
    pub slot: usize,
    pub peers: &'a [[u8; 32]],
    pub attempt_until: MonoInstant,
}
pub(super) struct Driver<'dht, 'node, 'app> {
    client: dht::Client<'dht>,
    timebase: Timebase,
    local: [u8; 32],
    policy: Policy,
    jobs: Vec<Job<'dht, 'node, 'app>>,
    publication: publication::Publisher<'dht>,
    hello: Workspace,
    timer: Option<(Instant, Pin<Box<Sleep>>)>,
    report: Report<'dht>,
}
impl<'dht, 'node, 'app> Driver<'dht, 'node, 'app> {
    pub(super) fn new(
        instance: &'dht mut dht::Instance,
        source: EndpointSource,
        timebase: Timebase,
        local: [u8; 32],
        policy: Policy,
    ) -> Result<Self> {
        let maximum = policy.maximum;
        let path_peers = policy.path_peers;
        if maximum == 0 || path_peers < 2 {
            return Err(Fault::InvalidInput.into());
        }
        if !Arc::ptr_eq(&source.clock(), &timebase.source()) {
            return Err(Fault::Conflict.into());
        }
        let mut limits = dht::Limits::default();
        limits.protocol.gets = maximum;
        limits.protocol.monitors = 0;
        limits.protocol.hellos = 0;
        limits.protocol.operations = 1;
        limits.protocol.known_per_get = 0; // A new path for the same HELLO remains useful.
        limits.protocol.source_bytes = maximum
            .checked_mul(256)
            .and_then(|bytes| bytes.checked_add(limits.protocol.frame_bytes))
            .ok_or(Fault::Overflow)?;
        let publication = publication::Publisher::new(
            policy.announce_interval,
            policy.write_timeout,
            limits.protocol.frame_bytes - dht::ipc::PUT_FIXED_LEN,
        );
        let client = dht::Client::new(instance, source, limits)?;
        let mut jobs = Vec::new();
        jobs.try_reserve_exact(maximum)?;
        Ok(Self {
            client,
            timebase,
            local,
            policy,
            jobs,
            publication,
            hello: Workspace::default(),
            timer: None,
            report: Report::default(),
        })
    }
    pub(super) fn report(&self) -> &Report<'dht> {
        &self.report
    }
    /// A destination remains reserved until its original GET or STOP retires.
    pub(super) fn contains(&self, peer: &[u8; 32]) -> bool {
        self.jobs.iter().any(|job| &job.original.peer == peer)
    }
    pub(super) fn start(&mut self, original: Discovery<'node, 'app>, hard: Instant) -> Result<()> {
        if self.report.closed {
            return Err(Fault::Closed.into());
        }
        if self.contains(&original.peer) {
            return Ok(());
        }
        if self.jobs.len() == self.policy.maximum {
            return Err(Fault::WouldBlock.into());
        }
        let hard = hard.min(self.timebase.native_bound(original.expires)?);
        let sample = self.timebase.sample()?;
        let now = sample.monotonic;
        if now >= original.expires || Instant::now() >= hard {
            return Err(Fault::Deadline.into());
        }
        let key = peer_key(&original.peer);
        let get = self.client.get(dht::Get {
            key: &key,
            block_type: HELLO,
            options: HELLO_OPTIONS,
            replication: self.policy.replication,
            extended_query: &[],
        })?;
        self.jobs.push(Job {
            original,
            get,
            key,
            hard,
            attempt_micros: (original.expires.0 - now.0).div_ceil(PATHS_PER_GET as u64),
            phase: JobPhase::Searching,
            clock: Freshness::new(sample),
            paths: Paths::new(),
        });
        self.report.started = self.report.started.saturating_add(1);
        Ok(())
    }
    fn stop(&mut self, index: usize) -> Result<()> {
        if self.jobs[index].phase == JobPhase::Stopping {
            return Ok(());
        }
        let cancel = self.client.stop(self.jobs[index].get)?;
        self.report.stop_requested = self.report.stop_requested.saturating_add(1);
        self.jobs[index].paths = Paths::new();
        match cancel {
            Cancel::BeforeIssue => {
                self.jobs.remove(index);
                self.report.stop_unissued = self.report.stop_unissued.saturating_add(1);
            }
            Cancel::Draining => self.jobs[index].phase = JobPhase::Stopping,
        }
        Ok(())
    }
    fn lost(&mut self, epoch: dht::Epoch<'dht>, cause: dht::LossCause) {
        self.report.source_losses = self.report.source_losses.saturating_add(1);
        self.report.last_epoch = Some(epoch);
        let cause = Arc::new(cause);
        self.report
            .first_loss
            .get_or_insert_with(|| Arc::clone(&cause));
        self.report.last_loss = Some(cause);
        let before = self.jobs.len();
        // The real client has physically retired this MQ and removed cancelled GETs.
        self.jobs.retain(|job| job.phase != JobPhase::Stopping);
        self.report.stopped_by_retirement = self
            .report
            .stopped_by_retirement
            .saturating_add((before - self.jobs.len()) as u64);
    }
    fn retire(&mut self) -> Result<()> {
        if let Some(Progress::Lost { epoch, cause, .. }) = self.client.retire_io()? {
            self.lost(epoch, cause);
        } else {
            let before = self.jobs.len();
            self.jobs.retain(|job| job.phase != JobPhase::Stopping);
            self.report.stopped_by_retirement = self
                .report
                .stopped_by_retirement
                .saturating_add((before - self.jobs.len()) as u64);
        }
        self.finish_publication()?;
        Ok(())
    }
    fn finish_publication(&mut self) -> Result<()> {
        if let Some(completion) = self.client.take_completion() {
            self.publication
                .complete(completion, &mut self.report.announcements)?;
        }
        Ok(())
    }
    /// Run before discovery I/O. Expiry returns the original ticket for clock-free
    /// local cleanup. Live GETs retain their IDs and deadlines if the MQ retires.
    pub(super) fn maintain(
        &mut self,
        announcement: Option<Announcement<'_, '_>>,
        mut status: impl FnMut(Discovery<'node, 'app>) -> DiscoveryStatus,
    ) -> Result<Option<Discovery<'node, 'app>>> {
        let native = Instant::now();
        if let Some(index) = self.jobs.iter().position(|job| native >= job.hard) {
            let original = self.jobs[index].original;
            let was_current = status(original) != DiscoveryStatus::Finished;
            self.stop(index)?;
            self.retire()?;
            if was_current {
                self.report.expired_searches = self.report.expired_searches.saturating_add(1);
                return Ok(Some(original));
            }
        }
        let sample = self.timebase.sample()?;
        if self.publication.maintain(
            &mut self.client,
            announcement,
            sample.absolute,
            native,
            self.policy.replication,
            &mut self.report.announcements,
        )? {
            // Once issued, a stale PUT can only be prevented from continuing by
            // physically retiring its original FIFO. Live GET intent survives.
            self.retire()?;
        }
        let now = sample.monotonic;
        let mut index = 0;
        while index < self.jobs.len() {
            if self.jobs[index].phase == JobPhase::Stopping {
                index += 1;
                continue;
            }
            let original = self.jobs[index].original;
            let state = status(original);
            if now >= original.expires || state == DiscoveryStatus::Finished {
                let before = self.jobs.len();
                self.stop(index)?;
                if now >= original.expires && state != DiscoveryStatus::Finished {
                    self.report.expired_searches = self.report.expired_searches.saturating_add(1);
                    return Ok(Some(original));
                }
                if self.jobs.len() < before {
                    continue;
                }
            } else {
                let job = &mut self.jobs[index];
                job.clock.observe(sample)?;
                job.phase = if state == DiscoveryStatus::Opening {
                    JobPhase::Opening
                } else {
                    JobPhase::Searching
                };
            }
            index += 1;
        }
        Ok(None)
    }
    /// Resume this round's scan after a candidate whose route is still blocked.
    pub(super) fn candidate_after(
        &mut self,
        cursor: usize,
    ) -> Result<Option<(usize, Path<'_, 'node, 'app>)>> {
        let first_job = cursor / PATH_STEPS;
        if first_job >= self.jobs.len() {
            return Ok(None);
        }
        let sample = self.timebase.sample()?;
        let native = Instant::now();
        for (index, job) in self.jobs.iter_mut().enumerate().skip(first_job) {
            if job.phase != JobPhase::Searching
                || native >= job.hard
                || sample.monotonic >= job.original.expires
            {
                continue;
            }
            let first_slot = if index == first_job {
                cursor % PATH_STEPS
            } else {
                0
            };
            job.clock.observe(sample)?;
            let limit = job.original.expires.min(MonoInstant(
                sample.monotonic.0.saturating_add(job.attempt_micros),
            ));
            if let Some((step, path, attempt_until)) = job.paths.next_after(
                first_slot,
                &job.clock,
                limit,
                &mut self.report.rejected_paths,
            ) {
                return Ok(Some((
                    index * PATH_STEPS + step + 1,
                    Path {
                        original: job.original,
                        slot: step % PATHS_PER_GET,
                        peers: &path.path,
                        attempt_until,
                    },
                )));
            }
        }
        Ok(None)
    }
    /// Node acknowledged admission to Book for the original ticket.
    pub(super) fn admitted(&mut self, original: Discovery<'node, 'app>, slot: usize) -> Result<()> {
        let index = self
            .jobs
            .iter()
            .position(|job| job.original == original)
            .ok_or(Fault::StaleGeneration)?;
        let (candidate, epoch) = self.jobs[index]
            .paths
            .entries
            .get_mut(slot)
            .and_then(Option::as_mut)
            .ok_or(Fault::StaleGeneration)?;
        candidate.attempted = true;
        self.report.admitted_paths = self.report.admitted_paths.saturating_add(1);
        self.report.last_admitted_source = Some(*epoch);
        self.jobs[index].phase = JobPhase::Opening;
        Ok(())
    }
    pub(super) fn reject(&mut self, original: Discovery<'node, 'app>, slot: usize, reason: Fault) {
        if let Some(job) = self.jobs.iter_mut().find(|job| job.original == original)
            && let Some(entry) = job.paths.entries.get_mut(slot)
        {
            *entry = None;
        }
        self.report.rejected_paths = self.report.rejected_paths.saturating_add(1);
        self.report.last_rejection = Some(reason);
    }
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if self.report.closed {
            self.timer = None;
            return Poll::Pending;
        }
        let (publication_at, publishing) = self.publication.wake(self.client.epoch().is_some());
        let target = self
            .jobs
            .iter()
            .map(|job| job.hard)
            .chain(publication_at)
            .min();
        if let Some(target) = target {
            if self.timer.as_ref().is_none_or(|(old, _)| *old != target) {
                self.timer = Some((target, Box::pin(tokio::time::sleep_until(target))));
            }
            if let Some((_, timer)) = &mut self.timer
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(Ok(())); // caller maintain physically retires before more IO
            }
        } else {
            self.timer = None;
        }
        if self.jobs.is_empty() && !publishing {
            return Poll::Pending;
        }
        if let Some(expiration) = self.publication.pending_expiration()
            && self.timebase.sample()?.absolute >= expiration
        {
            return Poll::Ready(Ok(()));
        }
        let progress = match self.client.poll_with_input(cx, target, true) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => match result {
                Ok(p) => p,
                Err(error) => return Poll::Ready(Err(error.into())),
            },
        };
        let result = match progress {
            Progress::Inbound(received) => {
                if let Event::Result { get, .. } = received.event()
                    && let Some(index) = self
                        .jobs
                        .iter()
                        .position(|job| job.get == *get && job.phase != JobPhase::Stopping)
                {
                    let sample = self.timebase.sample()?;
                    let job = &mut self.jobs[index];
                    if Instant::now() < job.hard && sample.monotonic < job.original.expires {
                        let result = received.result()?;
                        if result.key != &job.key
                            || result.block_type != HELLO
                            || result.id != self.client.request_id(job.get)?
                        {
                            return Poll::Ready(Err(Fault::Malformed.into()));
                        }
                        job.clock.observe(sample)?;
                        match validate(
                            result,
                            job.original.peer,
                            self.local,
                            &job.clock,
                            self.policy.path_peers,
                            self.policy.signature_profile,
                            &mut self.hello,
                        ) {
                            Ok(path) => {
                                if job.paths.insert(path, received.epoch(), &job.clock) {
                                    self.report.last_candidate_source = Some(received.epoch());
                                }
                            }
                            Err(
                                reason @ (Fault::Authentication
                                | Fault::Malformed
                                | Fault::InvalidInput
                                | Fault::Unsupported
                                | Fault::Truncated
                                | Fault::TooLarge
                                | Fault::Stale
                                | Fault::Timeout
                                | Fault::Deadline),
                            ) => {
                                self.report.rejected_paths =
                                    self.report.rejected_paths.saturating_add(1);
                                self.report.last_rejection = Some(reason);
                            }
                            Err(reason) => return Poll::Ready(Err(reason.into())),
                        }
                    }
                }
                Ok(())
            }
            Progress::Written {
                action: Action::Stop(get),
                ..
            } => {
                let index = self
                    .jobs
                    .iter()
                    .position(|job| job.get == get && job.phase == JobPhase::Stopping)
                    .ok_or(Fault::StaleGeneration)?;
                self.jobs.remove(index);
                self.report.stop_written = self.report.stop_written.saturating_add(1);
                Ok(())
            }
            Progress::Lost { epoch, cause, .. } => {
                self.lost(epoch, cause);
                self.finish_publication()
            }
            Progress::ConnectRetry { error, .. } => {
                self.report.retry_attempts = self.report.retry_attempts.saturating_add(1);
                self.report
                    .first_retry
                    .get_or_insert_with(|| Arc::new(error));
                Ok(())
            }
            Progress::Capacity(_) => Err(Fault::Capacity.into()),
            Progress::Completed(completion) => self
                .publication
                .complete(completion, &mut self.report.announcements)
                .map_err(Into::into),
            Progress::Unavailable(error) => Err(error.into()),
            Progress::Closed => Err(Fault::Closed.into()),
            _ => Ok(()),
        };
        Poll::Ready(result)
    }
    pub(super) fn close(&mut self) -> Result<()> {
        if self.report.closed {
            return Ok(());
        }
        let mut first = None;
        let mut index = 0;
        while index < self.jobs.len() {
            let before = self.jobs.len();
            if let Err(error) = self.stop(index) {
                first.get_or_insert(error);
                // The actual physical close below still retires this original.
                self.jobs[index].phase = JobPhase::Stopping;
            }
            if self.jobs.len() == before {
                index += 1;
            }
        }
        if let Some(Progress::Lost { epoch, cause, .. }) = self.client.close() {
            self.lost(epoch, cause);
        }
        if let Err(error) = self.finish_publication() {
            first.get_or_insert(error);
        }
        self.report.stopped_by_retirement = self
            .report
            .stopped_by_retirement
            .saturating_add(self.jobs.len() as u64);
        self.jobs.clear();
        self.report.closed = true;
        self.timer = None;
        first.map_or(Ok(()), Err)
    }
}
fn validate(
    result: dht::ipc::ResultMessage<'_>,
    expected: [u8; 32],
    local: [u8; 32],
    clock: &Freshness,
    maximum: usize,
    signature_profile: SignatureProfile,
    workspace: &mut Workspace,
) -> std::result::Result<Candidate, Fault> {
    if result.options & RECORD_ROUTE == 0 || !clock.is_live(result.expiration) {
        return Err(Fault::Stale);
    }
    let hello = workspace.parse_block(
        result.payload,
        gnunet_hello::Limits {
            maximum_input_bytes: 65535,
            maximum_address_bytes: 65535,
            maximum_addresses: 128,
        },
    )?;
    let expires = result.expiration.min(hello.expiration());
    if !clock.is_live(expires) {
        return Err(Fault::Stale);
    }
    hello.verify_at(signature_profile, clock.absolute())?;
    if hello.peer().as_bytes() != &expected {
        return Err(Fault::Authentication);
    }
    gnunet_dht::path::verify(
        result.payload,
        result.expiration.as_micros(),
        result.truncated_peer,
        result.put_path,
        result.get_path,
        &local,
    )
    .map_err(|failure| failure.reason)?;
    Ok(Candidate {
        path: recorded_route(local, expected, maximum, result.get_path, result.put_path)?,
        attempted: false,
        expires,
    })
}

fn recorded_route(
    local: [u8; 32],
    expected: [u8; 32],
    maximum: usize,
    get_path: RecordedPath<'_>,
    put_path: RecordedPath<'_>,
) -> std::result::Result<Vec<[u8; 32]>, Fault> {
    // Fixed GCPP_try_path_from_dht: reverse GET then PUT, erase a cycle at the
    // last occurrence. No absent endpoint or first-hop neighbor is fabricated.
    let count = get_path
        .len()
        .checked_add(put_path.len())
        .and_then(|n| n.checked_add(1))
        .ok_or(Fault::Overflow)?;
    let mut path = Vec::new();
    path.try_reserve_exact(count).map_err(|_| Fault::Capacity)?;
    path.push(local);
    for element in get_path.elements().rev().chain(put_path.elements().rev()) {
        let peer = element.signer();
        if let Some(index) = path.iter().position(|p| p == peer) {
            path.truncate(index + 1);
        } else {
            path.push(*peer);
        }
    }
    if !(2..=maximum).contains(&path.len()) || path.last() != Some(&expected) {
        return Err(Fault::Authentication);
    }
    if path.capacity() == path.len() {
        return Ok(path);
    }
    // A shortened route must not keep the backing of its discarded hops.
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(path.len())
        .map_err(|_| Fault::Capacity)?;
    retained.extend_from_slice(&path);
    Ok(retained)
}

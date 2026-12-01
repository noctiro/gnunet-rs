//! Actual bounded announcement/search state. Host ports own only original IO.
mod jobs;

use crate::types::{Brand, Key};
use crate::{
    Admission, ClientId, Error, JobId, Limits, Metrics, OutputId, QueryKind, Reply, SearchQuery,
    Times, Work,
};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use gnunet_regex::{
    Automaton, Hash,
    accept::{AcceptBlock, AcceptMaterial},
};
use gnunet_resources::{try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_wire::official::regex::{Request, SearchResult, StringBytes};
use jobs::{AnnStep, Cancellation, Job, JobKey, Kind, Phase, Role, State};
const HOUR: u64 = 3_600_000_000;
const DAY: u64 = 24 * HOUR;
fn bytes(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(input.len())
        .map_err(|_| Error::Capacity)?;
    v.extend_from_slice(input);
    Ok(v)
}
fn query_bytes(query: SearchQuery, input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    if let Some(suffix) = query.suffix(input)? {
        let size = suffix.len().checked_add(1).ok_or(Error::Capacity)?;
        body.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        body.extend_from_slice(suffix);
        body.push(0);
    }
    Ok(body)
}
fn paths(input: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(input.len())
        .map_err(|_| Error::Capacity)?;
    v.extend_from_slice(input);
    Ok(v)
}
struct Ann {
    dfa: Automaton,
    cadence: Cadence,
    cycle: u64,
    completed: u64,
    cursor: usize,
    stage: Stage,
    active: bool,
    due: Option<u64>,
    charge: usize,
}
enum Cadence {
    Interval(u64),
    Manual,
}

/// One original local publisher with no client MQ or wire request.
pub struct LocalAnnouncement(ClientId);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Stage {
    State,
    Sign,
}
struct Search {
    input: Vec<u8>,
    branches: usize,
}
struct Client {
    id: ClientId,
    closing: bool,
    close_requested: bool,
    ann: Option<Ann>,
    search: Option<Search>,
}
enum Coordinate {
    Target(usize),
    Cancel(usize),
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Delivery {
    Ready,
    Queued,
    Exposed,
}
struct Output {
    id: OutputId,
    client: ClientId,
    peer: [u8; 32],
    get: Vec<[u8; 32]>,
    put: Vec<[u8; 32]>,
    state: Delivery,
}
struct Seen {
    job: u64,
    hash: Hash,
}
/// Single original service allocation. Native source/expiry/IO ports are external.
pub struct Core {
    brand: Arc<Brand>,
    next: u64,
    clients: Vec<Client>,
    jobs: Vec<Job>,
    outputs: Vec<Output>,
    seen: VecDeque<Seen>,
    limits: Limits,
    now: Option<Times>,
    identity: Option<[u8; 32]>,
    identity_generation: u64,
    retained: usize,
    metrics: Metrics,
}
impl Core {
    /// Validate limits for demand-grown tables, without starting any backend or source.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        if limits.seen_results == 0
            || limits.seen_results > 1_000_000
            || limits.clients == 0
            || limits.clients > 4096
            || limits.jobs == 0
            || limits.jobs > 65536
            || limits.branches == 0
            || limits.outputs == 0
            || limits.output_paths > 2046
            || limits.input_bytes > 65530
            || limits.block_bytes >= gnunet_regex::MAX_BLOCK_BYTES
            || limits.block_bytes < 176
            || limits.retained_bytes == 0
            || limits.announcement_bytes == 0
        {
            return Err(Error::Protocol(gnunet_types::Error::InvalidInput));
        }
        validate_array_capacity::<Output>(limits.outputs).map_err(|_| Error::Capacity)?;
        Ok(Self {
            brand: Arc::new(Brand),
            next: 1,
            clients: Vec::new(),
            jobs: Vec::new(),
            outputs: Vec::new(),
            seen: VecDeque::new(),
            limits,
            now: None,
            identity: None,
            identity_generation: 0,
            retained: 0,
            metrics: Metrics::default(),
        })
    }
    /// Cumulative nonpersistent diagnostics for this original Core allocation.
    /// Values saturate and cannot grant job/IPC/backend authority.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.metrics
    }
    fn key(&mut self) -> Result<Key, Error> {
        let sequence = self.next;
        self.next = sequence
            .checked_add(1)
            .ok_or(Error::Protocol(gnunet_types::Error::Overflow))?;
        Ok(Key {
            brand: Arc::clone(&self.brand),
            sequence,
        })
    }
    fn reserve_job(&mut self) -> Result<JobKey, Error> {
        try_reserve_bounded(&mut self.jobs, self.limits.jobs, 1).map_err(|_| Error::Capacity)?;
        JobKey::allocate(&self.brand, &mut self.next)
    }
    fn index(&self, id: &ClientId) -> Result<usize, Error> {
        if !Arc::ptr_eq(&id.0.brand, &self.brand) {
            return Err(Error::Stale);
        }
        self.clients
            .iter()
            .position(|c| c.id == *id)
            .ok_or(Error::Stale)
    }
    fn coordinate(&self, id: &JobId) -> Result<Coordinate, Error> {
        if !Arc::ptr_eq(&id.0.brand, &self.brand) {
            return Err(Error::Stale);
        }
        self.jobs
            .iter()
            .enumerate()
            .find_map(|(index, job)| {
                if job.sequence() == id.0.sequence && job.kind().is_some() {
                    Some(Coordinate::Target(index))
                } else if job.cancel_matches(id.0.sequence) {
                    Some(Coordinate::Cancel(index))
                } else {
                    None
                }
            })
            .ok_or(Error::Stale)
    }
    fn target_index(&self, id: &JobId) -> Result<usize, Error> {
        match self.coordinate(id)? {
            Coordinate::Target(index) => Ok(index),
            Coordinate::Cancel(_) => Err(Error::Order),
        }
    }
    fn oi(&self, id: &OutputId) -> Result<usize, Error> {
        if !Arc::ptr_eq(&id.0.brand, &self.brand) {
            return Err(Error::Stale);
        }
        self.outputs
            .iter()
            .position(|o| o.id == *id)
            .ok_or(Error::Stale)
    }
    fn room(&self, amount: usize) -> Result<(), Error> {
        if self
            .retained
            .checked_add(amount)
            .is_none_or(|n| n > self.limits.retained_bytes)
        {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }
    fn charge(&mut self, amount: usize) -> Result<(), Error> {
        self.room(amount)?;
        self.retained += amount;
        Ok(())
    }
    fn time(&mut self, now: Times) -> Result<(), Error> {
        if self.now.is_some_and(|old| now.monotonic < old.monotonic) {
            return Err(Error::Clock);
        }
        self.now = Some(now);
        Ok(())
    }
    /// Allocate one original request owner. The IPC host calls this on MQ accept.
    /// Tokens never survive another Core.
    pub fn attach(&mut self) -> Result<ClientId, Error> {
        try_reserve_bounded(&mut self.clients, self.limits.clients, 1)
            .map_err(|_| Error::Capacity)?;
        let id = ClientId(self.key()?);
        self.clients.push(Client {
            id: id.clone(),
            closing: false,
            close_requested: false,
            ann: None,
            search: None,
        });
        Ok(id)
    }
    fn compile(
        &self,
        regex: StringBytes<'_>,
        compression: u16,
        cadence: Cadence,
        due: Option<u64>,
    ) -> Result<Ann, Error> {
        if regex.bytes().len() > self.limits.input_bytes {
            return Err(Error::Capacity);
        }
        let dfa = Automaton::compile(regex.bytes(), compression, self.limits.compiler)?;
        let mut charge = 0usize;
        for state in dfa.states() {
            charge = charge
                .checked_add(state.record().encoded_len()?)
                .and_then(|n| n.checked_add(128))
                .ok_or(Error::Capacity)?;
        }
        for index in 0..dfa.initial_count() {
            charge = charge
                .checked_add(dfa.initial(index).ok_or(Error::Order)?.encoded_len()?)
                .and_then(|n| n.checked_add(128))
                .ok_or(Error::Capacity)?;
        }
        let charge = charge
            .checked_mul(2)
            .and_then(|n| n.checked_add(dfa.language_expression().len()))
            .ok_or(Error::Capacity)?;
        if charge > self.limits.announcement_bytes {
            return Err(Error::Capacity);
        }
        Ok(Ann {
            dfa,
            cadence,
            cycle: 0,
            completed: 0,
            cursor: 0,
            stage: Stage::State,
            active: false,
            due,
            charge,
        })
    }
    /// Retain a bounded compiled policy before any local publication round is due.
    pub fn prepare_local_announcement(
        &mut self,
        regex: StringBytes<'_>,
        compression: u16,
    ) -> Result<LocalAnnouncement, Error> {
        let announcement = self.compile(regex, compression, Cadence::Manual, None)?;
        self.room(announcement.charge)?;
        let client = self.attach()?;
        let index = self.clients.len() - 1;
        self.retained += announcement.charge;
        self.clients[index].ann = Some(announcement);
        Ok(LocalAnnouncement(client))
    }
    /// Start one idle local round with the existing automaton and exact owner.
    pub fn announce_local(&mut self, local: &LocalAnnouncement, now: Times) -> Result<(), Error> {
        self.time(now)?;
        let index = self.index(&local.0)?;
        let client = &mut self.clients[index];
        if client.closing || client.close_requested {
            return Err(Error::Closing);
        }
        let ann = client.ann.as_mut().ok_or(Error::Order)?;
        if ann.active || ann.due.is_some() {
            return Err(Error::Order);
        }
        ann.due = Some(now.monotonic);
        Ok(())
    }
    /// Count fully locally submitted rounds for this publisher.
    pub fn local_rounds(&self, local: &LocalAnnouncement) -> Result<u64, Error> {
        let client = &self.clients[self.index(&local.0)?];
        if client.closing || client.close_requested {
            return Err(Error::Closing);
        }
        Ok(client.ann.as_ref().ok_or(Error::Order)?.completed)
    }
    /// Request retirement of the original local publisher and release it after
    /// its exact backend debts quiesce. False retains the same handle for polling.
    pub fn retire_local(&mut self, local: &LocalAnnouncement) -> Result<bool, Error> {
        let index = self.index(&local.0)?;
        if !self.clients[index].closing {
            self.disconnect(&local.0)?;
        }
        self.release(&local.0)
    }
    /// Admit the actual original request. At most one of EACH type per MQ.
    /// An error authorizes no ACK; the host physically closes that source.
    pub fn handle(
        &mut self,
        id: &ClientId,
        request: Request<'_>,
        now: Times,
    ) -> Result<Admission, Error> {
        self.time(now)?;
        let ci = self.index(id)?;
        if self.clients[ci].closing || self.clients[ci].close_requested {
            return Err(Error::Closing);
        }
        match request {
            Request::Announce {
                regex,
                compression,
                refresh_delay,
                ..
            } => {
                if self.clients[ci].ann.is_some() {
                    return Err(Error::Duplicate);
                }
                let announcement = self.compile(
                    regex,
                    compression,
                    Cadence::Interval(refresh_delay.as_micros()),
                    Some(now.monotonic),
                )?;
                self.charge(announcement.charge)?;
                self.clients[ci].ann = Some(announcement);
                Ok(Admission::Announce)
            }
            Request::Search { string } => {
                if self.clients[ci].search.is_some() {
                    return Err(Error::Duplicate);
                }
                let string = string.bytes();
                if string.len() > self.limits.input_bytes {
                    return Err(Error::Capacity);
                }
                let query = SearchQuery::start(string)?;
                let xquery = query_bytes(query, string)?;
                let input = bytes(string)?;
                self.room(
                    input
                        .len()
                        .checked_add(xquery.len())
                        .ok_or(Error::Capacity)?,
                )?;
                let key = self.reserve_job()?;
                self.retained += input.len() + xquery.len();
                self.clients[ci].search = Some(Search { input, branches: 1 });
                self.jobs.push(Job::planned(
                    key,
                    id.clone(),
                    Role::Search,
                    Kind::Get {
                        query,
                        xquery,
                        traversal: false,
                        counted: false,
                    },
                ));
                Ok(Admission::Search)
            }
        }
    }
    /// Actual new PILS identity/epoch event, including reconnect with the same key.
    /// Calls are events, not polling: every call advances the signer generation.
    pub fn set_identity(&mut self, peer: Option<[u8; 32]>, now: Times) -> Result<(), Error> {
        self.time(now)?;
        self.identity_generation = self
            .identity_generation
            .checked_add(1)
            .ok_or(Error::Order)?;
        self.identity = peer;
        for i in 0..self.clients.len() {
            if let Some(ann) = &mut self.clients[i].ann {
                let requeue =
                    matches!(ann.cadence, Cadence::Interval(_)) || ann.active || ann.due.is_some();
                ann.active = false;
                ann.cursor = 0;
                ann.stage = Stage::State;
                ann.due = requeue.then_some(now.monotonic);
            }
        }
        self.stop_where(Job::announcement);
        Ok(())
    }
    /// Advance actual refresh cursors fairly by at most one new work per client.
    /// Zero refresh is immediately due again after completion, never one-shot.
    pub fn tick(&mut self, now: Times) -> Result<(), Error> {
        self.time(now)?;
        if let Some(peer) = self.identity {
            for ci in 0..self.clients.len() {
                self.pump(ci, peer, now)?;
            }
        }
        Ok(())
    }
    /// Earliest original refresh or ready same-cycle continuation target. Actual
    /// backend/credit backpressure never becomes a zero-delay busy timer.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<u64> {
        if self.identity.is_none() || self.jobs.len() == self.limits.jobs {
            return None;
        }
        self.clients
            .iter()
            .filter_map(|c| {
                let ann = c.ann.as_ref()?;
                if c.closing
                    || c.close_requested
                    || self
                        .jobs
                        .iter()
                        .any(|j| j.client == c.id && (j.announcement() || j.stopping()))
                {
                    return None;
                }
                if ann.active {
                    self.now.map(|t| t.monotonic)
                } else {
                    ann.due
                }
            })
            .min()
    }
    fn record(ann: &Ann, index: usize) -> Result<gnunet_regex::Record<'_>, Error> {
        let states = ann.dfa.states();
        if index < states.len() {
            Ok(states.get(index).ok_or(Error::Order)?.record())
        } else {
            ann.dfa.initial(index - states.len()).ok_or(Error::Order)
        }
    }
    fn pump(&mut self, ci: usize, peer: [u8; 32], now: Times) -> Result<(), Error> {
        let client = &mut self.clients[ci];
        if client.closing || client.close_requested {
            return Ok(());
        }
        let Some(ann) = &mut client.ann else {
            return Ok(());
        };
        if self
            .jobs
            .iter()
            .any(|j| j.client == client.id && (j.announcement() || j.stopping()))
        {
            return Ok(());
        }
        if !ann.active {
            if ann.due.is_none_or(|due| due > now.monotonic) {
                return Ok(());
            }
            ann.cycle = ann.cycle.checked_add(1).ok_or(Error::Order)?;
            ann.cursor = 0;
            ann.stage = Stage::State;
            ann.active = true;
            ann.due = match ann.cadence {
                Cadence::Interval(frequency) if frequency != u64::MAX => {
                    now.monotonic.checked_add(frequency)
                }
                _ => None,
            };
        }
        if ann.cursor == ann.dfa.states().len() + ann.dfa.initial_count() {
            ann.completed = ann.completed.saturating_add(1);
            ann.active = false;
            return Ok(());
        }
        if self.jobs.len() == self.limits.jobs {
            return Ok(());
        }
        let record = Self::record(ann, ann.cursor)?;
        let (kind, step) = match ann.stage {
            Stage::State => {
                let size = record.encoded_len()?;
                if size > self.limits.block_bytes {
                    return Err(Error::Capacity);
                }
                let mut body = Vec::new();
                body.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
                body.resize(size, 0);
                record.encode(&mut body)?;
                (
                    Kind::Put {
                        key: record.key,
                        kind: 22,
                        expires: now.absolute.checked_add(HOUR).ok_or(Error::Order)?,
                        body,
                        counted: false,
                    },
                    AnnStep::State,
                )
            }
            Stage::Sign => {
                let material = AcceptMaterial::new(
                    record.key,
                    now.absolute.checked_add(DAY).ok_or(Error::Order)?,
                );
                (
                    Kind::Sign {
                        peer,
                        generation: self.identity_generation,
                        material,
                    },
                    AnnStep::Sign,
                )
            }
        };
        let role = Role::Ann {
            cycle: ann.cycle,
            record: ann.cursor,
            step,
        };
        let charge = kind.retained_bytes();
        let client = client.id.clone();
        self.room(charge)?;
        let key = self.reserve_job()?;
        self.retained += charge;
        self.jobs.push(Job::planned(key, client, role, kind));
        Ok(())
    }
    /// Borrow the next original work ONCE. The host must keep its actual backend
    /// source/operation/bounds until a matching terminal or quiescent retire.
    pub fn next_work(&mut self) -> Result<Option<Work<'_>>, Error> {
        self.next_work_with_sign(true)
    }
    /// Skip unleased signature work while the actual signer is full; retire and
    /// DHT progress remain available. No material is copied or separate job made.
    pub fn next_work_with_sign(&mut self, sign_ready: bool) -> Result<Option<Work<'_>>, Error> {
        if let Some(cancel) = self.jobs.iter_mut().find_map(Job::issue_cancel) {
            return Ok(Some(cancel));
        }
        Ok(self.jobs.iter_mut().find_map(|job| job.issue(sign_ready)))
    }
    /// Observe actual local provider PUT admission for this SAME issued job.
    /// Returns true only when its diagnostic counter was added once. False is a
    /// diagnostic no-op (stale/wrong-kind/phase/duplicate), never a business
    /// failure or permission to retry a native mutation. Work leasing and the
    /// later local terminal do not count as admission or remote storage.
    pub fn put_admitted(&mut self, id: &JobId) -> bool {
        let Ok(i) = self.target_index(id) else {
            return false;
        };
        let State::Running {
            phase: Phase::Issued,
            kind:
                Kind::Put {
                    kind,
                    body,
                    counted,
                    ..
                },
            ..
        } = &mut self.jobs[i].state
        else {
            return false;
        };
        if *counted {
            return false;
        }
        let kind = match *kind {
            22 => QueryKind::State,
            23 => QueryKind::Accept,
            _ => return false,
        };
        *counted = true;
        self.metrics.put_admitted(kind, body.len());
        true
    }
    /// Only the actual original GET admission: it is not a result or completion.
    pub fn get_started(&mut self, id: &JobId) -> Result<(), Error> {
        let i = self.target_index(id)?;
        let kind = match &mut self.jobs[i].state {
            State::Running { phase, kind, .. }
                if *phase == Phase::Issued && matches!(kind, Kind::Get { .. }) =>
            {
                *phase = Phase::Active;
                kind
            }
            State::Stopping {
                target: Some(kind), ..
            } => kind,
            _ => return Err(Error::Order),
        };
        let Kind::Get {
            traversal, counted, ..
        } = kind
        else {
            return Err(Error::Order);
        };
        if !*counted {
            *counted = true;
            if *traversal {
                self.metrics.node_admitted();
            }
        }
        Ok(())
    }
    fn remove_job(&mut self, index: usize) {
        let job = self.jobs.swap_remove(index);
        let sequence = job.sequence();
        if let Some(kind) = job.into_kind() {
            self.release_job_payload(sequence, kind);
        }
    }
    fn release_job_payload(&mut self, sequence: u64, kind: Kind) {
        self.retained -= kind.retained_bytes();
        if matches!(kind, Kind::Get { .. }) {
            self.seen.retain(|s| s.job != sequence);
        }
    }
    fn settle_target(&mut self, index: usize) {
        let job = &mut self.jobs[index];
        let sequence = job.sequence();
        if let State::Stopping { target, .. } = &mut job.state {
            if let Some(kind) = target.take() {
                self.release_job_payload(sequence, kind);
            }
        } else {
            self.remove_job(index);
        }
    }
    fn finish(&mut self, index: usize) -> Result<(), Error> {
        let job = &self.jobs[index];
        if job.stopping() {
            self.settle_target(index);
            return Ok(());
        }
        let transition = if let State::Running {
            role:
                Role::Ann {
                    cycle,
                    record,
                    step,
                },
            ..
        } = job.state
        {
            let ci = self.index(&job.client)?;
            if self.clients[ci].closing {
                None
            } else {
                let ann = self.clients[ci].ann.as_ref().ok_or(Error::Order)?;
                if ann.cycle != cycle || ann.cursor != record {
                    return Err(Error::Stale);
                }
                let accepting = match step {
                    AnnStep::State => Self::record(ann, record)?.accepting,
                    AnnStep::Accept => false,
                    AnnStep::Sign => return Err(Error::Order),
                };
                Some((ci, step, accepting))
            }
        } else {
            None
        };
        // Everything which can reject this original terminal is checked BEFORE
        // consuming its row. No native terminal can become an untracked orphan.
        if let Some((ci, step, accepting)) = transition {
            let ann = self.clients[ci].ann.as_mut().ok_or(Error::Order)?;
            if step == AnnStep::State && accepting {
                ann.stage = Stage::Sign;
            } else {
                ann.cursor += 1;
                ann.stage = Stage::State;
                if matches!(ann.cadence, Cadence::Manual)
                    && ann.cursor == ann.dfa.states().len() + ann.dfa.initial_count()
                {
                    ann.completed = ann.completed.saturating_add(1);
                    ann.active = false;
                }
            }
        }
        self.remove_job(index);
        Ok(())
    }
    /// Actual original local PUT transfer/API terminal only. There is no invented
    /// remote ACK, replication, disk-sync or reachability assertion.
    pub fn put_complete(&mut self, id: &JobId) -> Result<(), Error> {
        let i = self.target_index(id)?;
        if !matches!(self.jobs[i].kind(), Some(Kind::Put { .. }))
            || matches!(
                self.jobs[i].state,
                State::Running {
                    phase: Phase::Planned,
                    ..
                }
            )
        {
            return Err(Error::Order);
        }
        self.finish(i)
    }
    /// Actual PILS operation is quiescent. Verify original peer/generation,
    /// material and signature before producing a NEW accepting PUT job.
    pub fn complete_signature(
        &mut self,
        id: &JobId,
        peer: [u8; 32],
        signature: [u8; 64],
        now: Times,
    ) -> Result<(), Error> {
        self.time(now)?;
        let i = self.target_index(id)?;
        let Some(Kind::Sign {
            peer: original,
            generation,
            material,
        }) = self.jobs[i].kind()
        else {
            return Err(Error::Order);
        };
        if matches!(
            self.jobs[i].state,
            State::Running {
                phase: Phase::Planned,
                ..
            }
        ) {
            return Err(Error::Order);
        }
        if self.jobs[i].stopping() {
            self.settle_target(i);
            return Ok(());
        }
        if *original != peer
            || *generation != self.identity_generation
            || self.identity != Some(peer)
        {
            return Err(Error::Stale);
        }
        let encoded = material.finish(peer, signature);
        AcceptBlock::decode(&encoded)?.verify(now.absolute, &material.key())?;
        self.room(encoded.len())?;
        let body = bytes(&encoded)?;
        let key = material.key();
        let role = match self.jobs[i].state {
            State::Running {
                role:
                    Role::Ann {
                        cycle,
                        record,
                        step: AnnStep::Sign,
                    },
                ..
            } => Role::Ann {
                cycle,
                record,
                step: AnnStep::Accept,
            },
            _ => return Err(Error::Order),
        };
        let client = self.jobs[i].client.clone();
        let expires = now.absolute.checked_add(HOUR).ok_or(Error::Order)?;
        let next = JobKey::allocate(&self.brand, &mut self.next)?;
        self.remove_job(i);
        self.retained += body.len();
        self.jobs.push(Job::planned(
            next,
            client,
            role,
            Kind::Put {
                key,
                kind: 23,
                expires,
                body,
                counted: false,
            },
        ));
        Ok(())
    }
    /// Original backend failed AND is physically quiescent. Its client must close;
    /// this does not fabricate a wire error, search DONE or mutation success.
    pub fn backend_failed(&mut self, id: &JobId) -> Result<(), Error> {
        let i = self.target_index(id)?;
        if matches!(
            self.jobs[i].state,
            State::Running {
                phase: Phase::Planned,
                ..
            }
        ) {
            return Err(Error::Order);
        }
        let ci = self.index(&self.jobs[i].client)?;
        if !self.jobs[i].stopping() {
            self.clients[ci].close_requested = true;
        }
        self.settle_target(i);
        Ok(())
    }
    /// Actual repeated GET result from that SAME admitted original query.
    pub fn receive(&mut self, id: &JobId, reply: Reply<'_>, now: Times) -> Result<(), Error> {
        self.time(now)?;
        let ji = self.target_index(id)?;
        let job = &self.jobs[ji];
        let query = match job.state {
            State::Running {
                phase: Phase::Active,
                kind: Kind::Get { query, .. },
                ..
            } => query,
            State::Stopping { .. } => return Err(Error::Closing),
            _ => return Err(Error::Order),
        };
        if !query.matches_reply(&reply.key, reply.kind) {
            return Err(Error::Protocol(gnunet_types::Error::Malformed));
        }
        if reply.expires < now.absolute {
            return Err(Error::Expired);
        }
        let ci = self.index(&job.client)?;
        if self.clients[ci].closing || self.clients[ci].close_requested {
            return Err(Error::Closing);
        }
        let client = job.client.clone();
        if reply.block.len() > self.limits.block_bytes {
            return Err(Error::Capacity);
        }
        let digest = gnunet_crypto::hash512(reply.block);
        if self
            .seen
            .iter()
            .rev()
            .any(|s| s.job == id.0.sequence && s.hash == digest)
        {
            if query.kind() == QueryKind::Accept {
                AcceptBlock::decode(reply.block)?.check_expiration(now.absolute)?;
            }
            return Ok(());
        }
        if query.kind() == QueryKind::State {
            let search = self.clients[ci].search.as_ref().ok_or(Error::Order)?;
            let step = query.state(&search.input, reply.block)?;
            // Count actual traversal even if later branch admission is refused.
            self.metrics.edges_inspected(step.inspected);
            self.reserve_seen()?;
            if let Some(next) = step.next {
                self.branch(ci, next)?;
            }
        } else {
            if reply
                .get_path
                .len()
                .checked_add(reply.put_path.len())
                .is_none_or(|n| n > self.limits.output_paths)
            {
                return Err(Error::Capacity);
            }
            if self.outputs.len() == self.limits.outputs {
                return Err(Error::Capacity);
            }
            let checked = query.accept(reply.block, now.absolute)?;
            let charge = reply
                .get_path
                .len()
                .checked_add(reply.put_path.len())
                .and_then(|n| n.checked_mul(32))
                .ok_or(Error::Capacity)?;
            self.room(charge)?;
            self.reserve_seen()?;
            try_reserve_bounded(&mut self.outputs, self.limits.outputs, 1)
                .map_err(|_| Error::Capacity)?;
            let get = paths(reply.get_path)?;
            let put = paths(reply.put_path)?;
            let output = OutputId(self.key()?);
            self.retained += charge;
            self.outputs.push(Output {
                id: output,
                client,
                peer: checked.peer(),
                get,
                put,
                state: Delivery::Ready,
            });
            // Count a genuine checked result successfully retained by this
            // original query; duplicate/failing input grants no found result.
            self.metrics.accepting_found(reply.block.len());
        }
        // Cache pressure only shortens duplicate history for these live GETs.
        if self.seen.len() == self.limits.seen_results {
            self.seen.pop_front();
        }
        self.seen.push_back(Seen {
            job: id.0.sequence,
            hash: digest,
        });
        Ok(())
    }
    fn reserve_seen(&mut self) -> Result<(), Error> {
        if self.seen.len() < self.limits.seen_results {
            try_reserve_bounded_deque(&mut self.seen, self.limits.seen_results, 1)
                .map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }
    fn branch(&mut self, ci: usize, query: SearchQuery) -> Result<(), Error> {
        let client = self.clients[ci].id.clone();
        if self.jobs.iter().any(|job| {
            job.client == client
                && matches!(job.kind(), Some(Kind::Get { query: existing, .. }) if *existing == query)
        }) {
            return Ok(());
        }
        let search = self.clients[ci].search.as_ref().ok_or(Error::Order)?;
        if search.branches == self.limits.branches || self.jobs.len() == self.limits.jobs {
            return Err(Error::Capacity);
        }
        let xquery = query_bytes(query, &search.input)?;
        self.room(xquery.len())?;
        let key = self.reserve_job()?;
        self.clients[ci]
            .search
            .as_mut()
            .ok_or(Error::Order)?
            .branches += 1;
        self.retained += xquery.len();
        self.jobs.push(Job::planned(
            key,
            client,
            Role::Search,
            Kind::Get {
                query,
                xquery,
                traversal: query.kind() == QueryKind::State,
                counted: false,
            },
        ));
        Ok(())
    }
    /// Backend/source failure requires physical client retirement by the host.
    pub fn needs_close(&self, id: &ClientId) -> Result<bool, Error> {
        Ok(self.clients[self.index(id)?].close_requested)
    }
    /// Called AFTER physical original MQ retirement. Never emits a wire CANCEL.
    /// Ready output is known unqueued; Queued/Exposed output debt stays retained.
    pub fn disconnect(&mut self, id: &ClientId) -> Result<(), Error> {
        let ci = self.index(id)?;
        self.clients[ci].closing = true;
        self.stop_where(|job| job.client == *id);
        let mut i = 0;
        while i < self.outputs.len() {
            if self.outputs[i].client == *id && self.outputs[i].state == Delivery::Ready {
                self.remove_output(i);
            } else {
                i += 1;
            }
        }
        Ok(())
    }
    fn stop_where(&mut self, mut choose: impl FnMut(&Job) -> bool) {
        let mut i = 0;
        while i < self.jobs.len() {
            if choose(&self.jobs[i]) && !self.jobs[i].stop() {
                self.remove_job(i);
            } else {
                i += 1;
            }
        }
    }
    /// The EXACT original retire operation is actually quiescent. Admission of a
    /// cancel command or closing only its caller's future is insufficient.
    pub fn retired(&mut self, id: &JobId) -> Result<(), Error> {
        let Coordinate::Cancel(i) = self.coordinate(id)? else {
            return Err(Error::Order);
        };
        if !matches!(
            self.jobs[i].state,
            State::Stopping {
                cancel: Cancellation::Issued,
                ..
            }
        ) {
            return Err(Error::Order);
        }
        self.remove_job(i);
        Ok(())
    }
    /// Original oldest unqueued result. Repeated borrowing returns the SAME id.
    pub fn next_output(&self, id: &ClientId) -> Result<Option<OutputId>, Error> {
        let ci = self.index(id)?;
        if self.clients[ci].closing || self.clients[ci].close_requested {
            return Ok(None);
        }
        Ok(self
            .outputs
            .iter()
            .find(|o| o.client == *id && o.state == Delivery::Ready)
            .map(|o| o.id.clone()))
    }
    /// Borrow only a genuinely checked accepting result and original route paths.
    pub fn output(&self, id: &OutputId) -> Result<SearchResult<'_>, Error> {
        let o = &self.outputs[self.oi(id)?];
        Ok(SearchResult {
            peer: o.peer,
            get_path: &o.get,
            put_path: &o.put,
        })
    }
    /// Actual standard response enqueue on the original client MQ, not a write.
    pub fn queued(&mut self, id: &OutputId) -> Result<(), Error> {
        let i = self.oi(id)?;
        if self.outputs[i].state != Delivery::Ready
            || self.clients[self.index(&self.outputs[i].client)?].closing
            || self.clients[self.index(&self.outputs[i].client)?].close_requested
        {
            return Err(Error::Order);
        }
        self.outputs[i].state = Delivery::Queued;
        Ok(())
    }
    /// Actual positive partial-write exposure; repeating it cannot mint a result.
    pub fn exposed(&mut self, id: &OutputId) -> Result<(), Error> {
        let i = self.oi(id)?;
        if self.outputs[i].state == Delivery::Ready {
            return Err(Error::Order);
        }
        self.outputs[i].state = Delivery::Exposed;
        Ok(())
    }
    fn remove_output(&mut self, index: usize) {
        let o = self.outputs.remove(index);
        self.retained -= (o.get.len() + o.put.len()) * 32;
    }
    /// Actual whole write on the same original MQ, never a remote application ACK.
    pub fn written(&mut self, id: &OutputId) -> Result<(), Error> {
        let i = self.oi(id)?;
        if self.outputs[i].state == Delivery::Ready {
            return Err(Error::Order);
        }
        self.remove_output(i);
        Ok(())
    }
    /// Called only after disconnect/actual Framed retirement for original queued debt.
    pub fn aborted(&mut self, id: &OutputId) -> Result<(), Error> {
        let i = self.oi(id)?;
        if !self.clients[self.index(&self.outputs[i].client)?].closing
            || self.outputs[i].state == Delivery::Ready
        {
            return Err(Error::Order);
        }
        self.remove_output(i);
        Ok(())
    }
    /// Number of outstanding original operations and cancellations. A number
    /// alone is diagnostic; it is not a backend quiescence receipt.
    #[must_use]
    pub fn pending_jobs(&self) -> usize {
        self.jobs.iter().map(Job::pending).sum()
    }
    /// All actual clients have been physically retired/released, every backend
    /// target/cancel row has a matching terminal, and no output debt remains.
    #[must_use]
    pub fn quiescent(&self) -> bool {
        self.clients.is_empty() && self.jobs.is_empty() && self.outputs.is_empty()
    }
    /// True removes a physically disconnected client with NO original backend or
    /// output debt. False means caller must retain the SAME id and keep draining.
    pub fn release(&mut self, id: &ClientId) -> Result<bool, Error> {
        let ci = self.index(id)?;
        if !self.clients[ci].closing {
            return Err(Error::Order);
        }
        if self.jobs.iter().any(|j| j.client == *id) || self.outputs.iter().any(|o| o.client == *id)
        {
            return Ok(false);
        }
        let client = self.clients.swap_remove(ci);
        if let Some(ann) = client.ann {
            self.retained -= ann.charge;
        }
        if let Some(search) = client.search {
            self.retained -= search.input.len();
        }
        if self.quiescent() {
            self.clients = Vec::new();
            self.jobs = Vec::new();
            self.outputs = Vec::new();
            self.seen = VecDeque::new();
        }
        Ok(true)
    }
}

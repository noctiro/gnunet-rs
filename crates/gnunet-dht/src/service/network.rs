//! Bounded original-source R5N business owner. The native underlay must admit
//! authenticated peer sources and retain complete frames before `admitted`.
//! This module creates no listener, session, key, worker, scheduler or ACK.
use super::{
    Brand, ClientId, Destination, LocalOwner, Output, Reply, ValidatedBlock, ValidatedReply,
    Validity,
    output::{Observation, Stage},
    payloads::PreparedPayload,
    replies::{BlockNotice, ReplyContext},
};
use crate::routing::{self, Forwarding, PeerBloom, Selection, roster::Roster};
use alloc::vec::Vec;
use gnunet_block::{BlockType, Reply as BlockReply};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_hash::hash512;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{
    AbsoluteTime,
    dht::{Path, PeerMessage, PeerPacket, PutMessage, ResultMessage, RouteOptions, ipc},
};
mod types;
use types::RoutingIdentity;
pub use types::*;
mod client;
use client::Retry;
mod filter;
pub use super::TypeCapability;
pub use filter::{Filter, KeyedValidity, NetworkBlocks};
mod frames;
use frames::{Block, Pending, PutBatch, ResultFrame, Staged};
mod incoming;
mod jobs;
use jobs::{Charge, Class, Jobs, Terminal};
mod lookup;
use lookup::GetQuery;
mod cache;
mod monitors;
use monitors::{Fanouts, MonitorFanout};
mod peers;
use peers::Peers;
mod puts;
use puts::Puts;
mod queue;
use queue::serial_index;
mod routes;
use routes::{ReverseRoutes, Slot};
mod schedule;
use schedule::Retries;

enum BlockOrigin<'a> {
    PeerPut {
        cache: bool,
    },
    PeerResult {
        query_key: &'a [u8; 64],
        cache: bool,
    },
    ForeignHello,
}

struct PreparedFanout<'id> {
    jobs: Vec<Staged<'id>>,
    payload: PreparedPayload,
}
/// Same original local owner plus bounded peers, retries and reverse routes.
/// Native queue/physical debts remain with the original native owner after a
/// complete handoff. An empty queue here does not certify native quiescence.
pub struct NetworkOwner<'id> {
    local: LocalOwner<'id>,
    limits: Limits,
    policy: Policy,
    serial: u64,
    cache_serial: u64,
    cache_completion: Option<cache::CacheCompletion<'id>>,
    peers: Peers<'id>,
    routes: ReverseRoutes<'id>,
    pending: Jobs<'id>,
    monitor_fanouts: Fanouts<'id>,
    // Query admission order is also the tie-break among eligible retries.
    retries: Retries<Retry<'id>, u64>,
    unrouted: Puts<'id>,
    put_first: bool,
    closed: bool,
}
impl<'id> NetworkOwner<'id> {
    /// Adopt exactly one existing local/cache owner; no new Instance is forged.
    pub fn new(
        mut local: LocalOwner<'id>,
        identity: [u8; 32],
        limits: Limits,
        policy: Policy,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if local.closed {
            return Err(Error::Closed);
        }
        let routes = ReverseRoutes::new(limits.routes)?;
        let identity = RoutingIdentity::new(identity);
        let peers = Peers::new(identity, local.brand, limits.peers, limits.bucket_size)?;
        local
            .cache
            .set_routing_scope(peers.local().key(), limits.cache_path_bytes);
        if let Some(cache) = &mut local.external_cache {
            cache.set_routing_scope(
                *peers.local().public(),
                limits.cache_path_bytes,
                limits.path_entries,
            );
        }
        Ok(Self {
            peers,
            routes,
            pending: Jobs::new(limits)?,
            monitor_fanouts: Fanouts::new(limits)?,
            retries: Retries::new(local.limits.queries)?,
            unrouted: Puts::new(limits.unrouted_puts)?,
            put_first: true,
            local,
            limits,
            policy,
            serial: 0,
            cache_serial: 0,
            cache_completion: None,
            closed: false,
        })
    }
    /// Adopt an actual new local PILS routing identity without replacing any
    /// local client, cache payload, query, reverse route or original PUT intent.
    /// Same-identity observations are no-ops. Old unadmitted frames retire;
    /// issued signatures keep their original tombstones until real completion.
    /// The containing host independently owns every already admitted native send
    /// and must bind each new tracked operation to a matching actual carrier.
    pub fn update_identity(&mut self, identity: [u8; 32]) -> Result<bool, Error> {
        self.open()?;
        if &identity == self.peers.local().public() {
            return Ok(false);
        }
        // The host must first retire any actual peer already claiming the new
        // local identity. Refuse before changing jobs, paths or retry state.
        if self.peers.contains_identity(&identity) {
            return Err(Error::Conflict);
        }
        self.pending.retire_matching(|_| true);
        self.prune_unissued();
        let identity = RoutingIdentity::new(identity);
        self.local.cache.rotate_identity(identity.key());
        if let Some(cache) = &mut self.local.external_cache {
            cache.set_routing_scope(
                *identity.public(),
                self.limits.cache_path_bytes,
                self.limits.path_entries,
            );
        }
        self.local.replace_own_hello(None);
        self.peers.rotate(identity);
        self.wake_puts();
        Ok(true)
    }
    /// Whether to try a discovered address with the current routing identity and peer roster.
    /// Existing peers may offer another address even when their bucket is full.
    #[must_use]
    pub fn wants_peer_address(&self, identity: &[u8; 32]) -> bool {
        !self.closed && self.peers.wants_address(identity)
    }
    /// Whether this connected peer currently holds a forwarding slot in its XOR bucket.
    ///
    /// # Errors
    /// Rejects a foreign or retired peer token.
    pub fn has_routing_slot(&self, peer: Peer<'id>) -> Result<bool, Error> {
        self.peers.has_routing_slot(peer)
    }
    /// Admit one actual authenticated source. A replacement must first retire
    /// its old source token; a matching public identity does not revive it.
    pub fn connect_peer(&mut self, identity: [u8; 32]) -> Result<Peer<'id>, Error> {
        self.open()?;
        if &identity == self.peers.local().public() || self.peers.contains_identity(&identity) {
            return Err(Error::Conflict);
        }
        if self.peers.is_full() {
            return Err(Error::Capacity);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let token = Peer {
            brand: self.local.brand,
            serial,
        };
        self.peers.insert(token, identity)?;
        self.serial = serial;
        self.wake_puts();
        Ok(token)
    }
    /// Permanently retire this exact source. Issued signatures keep tombstones
    /// until their actual original native operation terminates.
    pub fn disconnect_peer(&mut self, peer: Peer<'id>) -> Result<(), Error> {
        let index = self.peers.index(peer)?;
        self.peers.remove(index);
        self.routes.detach(peer);
        self.pending.retire_matching(|job| job.peer == peer);
        self.prune_unissued();
        self.wake_puts();
        Ok(())
    }
    /// Original local IPC source admission.
    pub fn connect_client(&mut self) -> Result<ClientId<'id>, Error> {
        self.open()?;
        self.local.connect()
    }
    /// Stop only this original client's queries and unadmitted retry frames.
    pub fn disconnect_client(&mut self, client: ClientId<'id>) -> Result<(), Error> {
        let queries = self.local.queries.len();
        self.local.disconnect(client)?;
        self.prune_monitor_targets();
        self.prune_ended_queries(queries);
        Ok(())
    }
    /// Transfer the next local response or observation. The host alternates
    /// original recipient admissions with the ready peer monitor lane.
    pub fn take_local_output(&mut self) -> Option<Output<'id>> {
        self.local.take_output()
    }
    /// Transfer the next original peer GET or PUT observation whose forwarding
    /// disposition is known. A transfer is not a native write receipt.
    pub fn take_ready_monitor(&mut self) -> Option<Output<'id>> {
        self.monitor_fanouts.take_ready()
    }
    /// Revoke removed monitor selections from a handed-off output group.
    /// Returns whether the group still has any recipients. Call after each
    /// successful MONITOR_STOP, before another notice or selector is admitted.
    pub fn retain_monitor_recipients(&self, destination: &mut Destination<'id>) -> bool {
        destination.retain_monitors(&self.local.monitors)
    }
    fn prune_monitor_targets(&mut self) {
        self.monitor_fanouts.retain_recipients(&self.local.monitors);
    }
    /// Ordinary local/cache diagnostic snapshot.
    #[must_use]
    pub fn local_snapshot(&self) -> super::Snapshot {
        self.local.snapshot()
    }
    /// Network-state snapshot; no remote processing is inferred.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let pending = self.pending.usage();
        let monitor = self.monitor_fanouts.usage();
        let puts = self.put_stats();
        Snapshot {
            peers: self.peers.len(),
            routes: self.routes.len(),
            jobs: pending.frames,
            bytes: pending.bytes,
            cache_path_bytes: self.local.cache.path_bytes(),
            monitor_fanouts: self.monitor_fanouts.len(),
            monitor_frames: monitor.frames,
            monitor_bytes: monitor.bytes,
            unrouted_puts: puts.retained,
            unrouted_put_bytes: puts.payload_bytes,
            issued: self.pending.issued(),
            closed: self.closed,
        }
    }
    /// Inspect genuine original jobs without allocating. A containing native
    /// owner records each new job's hard target using the native anchor captured
    /// before the business step that created it; later peeks never renew it.
    /// New jobs append in original serial order; retirement preserves that order.
    pub fn jobs(
        &self,
    ) -> impl DoubleEndedIterator<Item = JobInfo<'id>> + ExactSizeIterator + Clone + '_ {
        self.pending.rows().iter().map(Self::pending_info)
    }
    /// Whether this exact original job remains owned, including issued signing
    /// tombstones. Foreign instances and retired jobs return false. This is a
    /// bounded O(log n) lookup without allocation, not a native admission fact.
    #[must_use]
    pub fn owns_job(&self, job: Job<'id>) -> bool {
        self.job_index(job).is_ok()
    }
    /// Inspect one exact currently owned job without allocating or renewing its
    /// targets. Issued/retiring jobs remain observable until actual retirement;
    /// a foreign-instance or retired token returns None.
    #[must_use]
    pub fn job_info(&self, job: Job<'id>) -> Option<JobInfo<'id>> {
        self.job_index(job)
            .ok()
            .map(|index| Self::pending_info(&self.pending.rows()[index]))
    }
    fn pending_info(p: &Pending<'id>) -> JobInfo<'id> {
        JobInfo {
            job: p.job,
            peer: p.peer,
            until: p.until,
            issued: p.state.issued(),
            retiring: p.state.retiring(),
            put: p.put,
        }
    }
    /// Actual configured/NSE estimate replacement, without recreating sources.
    pub fn set_policy(&mut self, policy: Policy) {
        self.policy = policy;
        // A genuine new routing estimate may change an unsubmitted fanout's
        // capacity requirement; it never changes its original retention bound.
        self.wake_puts();
    }
    /// Consume one complete official peer frame on the original admitted source.
    /// BLOCK validation and tracked path verification precede route/cache effects.
    pub fn ingest_peer(
        &mut self,
        peer: Peer<'id>,
        input: &[u8],
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome, Error> {
        self.open()?;
        self.peer(peer)?;
        self.admit_peer_packet(peer, PeerPacket::decode(input)?, now, blocks, entropy)
    }
    /// Consume a routing packet whose layout was already checked by the carrier.
    /// Peer admission, BLOCK validation and verification of the recorded path
    /// still belong to this owner.
    ///
    /// # Errors
    /// Refuses a stale peer, an invalid block or path, or work that exceeds the
    /// original owner's capacity.
    pub fn ingest_peer_packet(
        &mut self,
        peer: Peer<'id>,
        packet: PeerPacket<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome, Error> {
        self.open()?;
        self.peer(peer)?;
        self.admit_peer_packet(peer, packet, now, blocks, entropy)
    }
    fn admit_peer_packet(
        &mut self,
        peer: Peer<'id>,
        packet: PeerPacket<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome, Error> {
        match packet.message() {
            PeerMessage::Get(message) => self.get(peer, message, now, blocks, entropy),
            PeerMessage::Put(message) => self.put(peer, message, now, blocks, entropy),
            PeerMessage::Result(message) => self.result(peer, message, now, blocks),
        }
    }
    /// Advance canonical deadlines and attempt eligible local retries. A GET
    /// keeps its query and a PUT keeps its intent's fixed retention bound.
    pub fn tick(
        &mut self,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        self.local.tick(now)?;
        self.routes.expire(now);
        let fanouts = &mut self.monitor_fanouts;
        self.pending
            .expire(now, &mut self.local.payloads, |monitor| {
                fanouts.settle(monitor, Terminal::Retired);
            });
        if self.closed {
            return Ok(());
        }
        self.unrouted.expire(now, &mut self.local.payloads);
        for offset in 0..2 {
            let put = (offset == 0) == self.put_first;
            let progressed = if put {
                self.retry_put(now, blocks, entropy)?
            } else {
                self.retry_get(now, blocks, entropy)?
            };
            if progressed {
                self.put_first = !put;
                break;
            }
        }
        self.pending.reclaim_rows();
        Ok(())
    }
    /// Earliest original finite logical target. The native owner must also use
    /// its original native alarms; this value never grants a fresh operation.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<u64> {
        self.pending
            .next_expiry()
            .into_iter()
            .chain(self.routes.next_deadline())
            .chain(self.next_get_wakeup())
            .chain(self.unrouted.next_wakeup(&self.pending))
            .min()
    }
    /// Borrow bounded original work in transmission preference order. Issued
    /// retirement debts remain first; otherwise RESULT jobs precede GET/PUT,
    /// retaining original order within each class. The host checks its actual
    /// resource availability and can skip a busy candidate. No queue/payload is
    /// copied, no effect starts, and already issued work is not preempted.
    pub fn work(&self) -> impl Iterator<Item = Work<'_, 'id>> {
        let retire = self.pending.in_class(Class::Retire).map(|p| Work::Retire {
            job: p.job,
            peer: p.peer,
        });
        let results = self
            .pending
            .in_class(Class::Result)
            .map(|p| self.active_work(p));
        let requests = self
            .pending
            .in_class(Class::Request)
            .map(|p| self.active_work(p));
        retire.chain(results).chain(requests)
    }
    /// Peek the first original preference without consuming it. Hosts with
    /// independent native resources should consider work() and skip busy items.
    #[must_use]
    pub fn next_work(&self) -> Option<Work<'_, 'id>> {
        self.work().next()
    }
    fn active_work<'work>(&'work self, p: &'work Pending<'id>) -> Work<'work, 'id> {
        match self.pending.view(p, &self.local.payloads) {
            None => Work::Sign {
                job: p.job,
                peer: p.peer,
                frame_bytes: p.frame.wire_len(),
                until: p.until,
            },
            Some(frame) => Work::Send {
                job: p.job,
                peer: p.peer,
                kind: p.kind,
                frame,
                until: p.until,
            },
        }
    }
    /// Materialize the original purpose-6 region for one unissued path job.
    /// Read this only after selecting its carrier. Reading the bytes does not
    /// record admission, change its deadline, or authorize a different job.
    ///
    /// # Errors
    ///
    /// Rejects foreign or stale jobs, jobs already issued or retiring, and
    /// frames that do not need a signature.
    pub fn signing_material(&self, job: Job<'id>) -> Result<[u8; crate::path::SIGNED_LEN], Error> {
        let pending = &self.pending.rows()[self.job_index(job)?];
        if pending.state.issued() || pending.state.retiring() {
            return Err(Error::Conflict);
        }
        pending
            .frame
            .signing_material(self.peer(pending.peer)?.public())
    }

    /// Mark actual original PILS admission only after it retained this material.
    pub fn sign_started(&mut self, job: Job<'id>) -> Result<(), Error> {
        let index = self.job_index(job)?;
        self.pending.start_signature(index)
    }
    /// Accept only the actual callback for an issued original job, verifying the
    /// exact original local key/purpose/material before exposing its same frame.
    pub fn signed(&mut self, job: Job<'id>, signature: [u8; 64]) -> Result<Signed, Error> {
        let index = self.job_index(job)?;
        let pending = &self.pending.rows()[index];
        if !pending.state.issued() {
            return Err(Error::Conflict);
        }
        if pending.state.retiring() {
            self.remove_job(index, Terminal::Retired)?;
            return Ok(Signed::Retired);
        }
        let sender = EddsaPublicKey::from_bytes(*self.peers.local().public());
        let successor = self.peers.identity(pending.peer)?.public();
        self.pending.seal(index, sender, successor, &signature)?;
        Ok(Signed::Ready)
    }
    /// Original signature failed/was canceled and its native owner is terminal.
    /// The host separately retains the actual provider error; no frame is sent.
    pub fn signing_failed(&mut self, job: Job<'id>) -> Result<(), Error> {
        let i = self.job_index(job)?;
        if !self.pending.rows()[i].state.issued() {
            return Err(Error::Conflict);
        }
        self.remove_job(i, Terminal::Retired).map(drop)
    }
    /// Transfer the same complete frame after real native FIFO admission. This
    /// returns the original PUT whose retry authority ended, if any. Other
    /// frames, including later siblings of that PUT, return `None`. Admission
    /// never claims written bytes, remote storage or remote callback success.
    pub fn admitted(
        &mut self,
        job: Job<'id>,
        peer: Peer<'id>,
    ) -> Result<Option<PutId<'id>>, Error> {
        let i = self.job_index(job)?;
        let p = &self.pending.rows()[i];
        if p.peer != peer || p.state.issued() || p.state.retiring() || p.frame.needs_signature() {
            return Err(Error::Conflict);
        }
        self.remove_job(i, Terminal::Admitted)
    }
    /// Clock-free cancellation of this original job by the native owner. A
    /// hard deadline is not a provider completion: issued work keeps its original
    /// tombstone until `retired` or its genuine signature callback arrives.
    pub fn cancel_job(&mut self, job: Job<'id>) -> Result<(), Error> {
        let i = self.job_index(job)?;
        if self.pending.rows()[i].state.issued() {
            self.pending.retire(i);
        } else {
            self.remove_job(i, Terminal::Retired)?;
        }
        Ok(())
    }
    /// Originate one genuine autonomous FIND PEER round for this node's own
    /// identity hash. The caller supplies the same original finite round target;
    /// retries while capacity is refused must not renew it. No local client,
    /// request id, reverse route or remote completion is manufactured.
    pub fn find_peers(
        &mut self,
        now: u64,
        until: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<usize, Error> {
        self.open()?;
        if until <= now || until == u64::MAX {
            return Err(Error::Deadline);
        }
        let key = *self.peers.local().key();
        blocks.query(13, &key, &[])?;
        let mut filter = self.group(13, None, blocks, entropy)?;
        for peer in self.peers.identities() {
            filter.mark(peer.key())?;
        }
        let mut outputs = self.forward_get(
            GetQuery::local(
                13,
                RouteOptions::FIND_APPROXIMATE | RouteOptions::RECORD_ROUTE,
                4,
                &key,
                &[],
            ),
            &filter,
            PeerBloom::empty(),
            now,
            entropy,
        )?;
        // The round was minted before this attempt. Logical clock rollback or
        // another capacity attempt cannot give these new jobs a fresh target.
        let prepared = if let Some(batch) = &mut outputs {
            batch.until = until;
            batch.plan.len()
        } else {
            0
        };
        self.pending
            .reserve_get(outputs.as_ref(), Charge::default())?;
        self.pending.commit_get(outputs, None, &mut self.serial);
        Ok(prepared)
    }
    /// Cache/deliver a genuinely observed public HELLO using the installed
    /// verifier, derived key and original volatile cache policy. Even a genuine
    /// signed copy of our own HELLO from a remote observer cannot replace the
    /// actual local PILS announcement.
    pub fn observe_hello(
        &mut self,
        payload: &[u8],
        now: u64,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<(), Error> {
        let (key, expiration) = self.hello_facts(payload, now, blocks)?;
        let block = hello_block(&key, payload, expiration);
        self.accept_block(&block, BlockOrigin::ForeignHello, now, blocks, None)
    }
    /// Observe the actual current local PILS announcement, in that original
    /// source's observation order. Native callers must not route remote HELLOs
    /// through this entry. Validation and derived local-peer identity remain
    /// mandatory; expiration is a bound, never a publication-version counter.
    /// Exactly one payload is retained independently of ordinary cache quota.
    pub fn observe_local_hello(
        &mut self,
        payload: &[u8],
        now: u64,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<(), Error> {
        let (key, expiration) = self.hello_facts(payload, now, blocks)?;
        if &key != self.peers.local().key() {
            return Err(Error::Authentication);
        }
        // Keep the current announcement separate from ordinary local results.
        let block = hello_block(&key, payload, expiration);
        let prepared = self.local.payloads.prepare(payload)?;
        if prepared.capacity(&self.local.payloads) > self.local.limits.block_bytes {
            return Err(Error::Capacity);
        }
        let payload = self.local.payloads.store(prepared);
        self.local
            .replace_own_hello(Some(super::Entry::new(&block, payload, Vec::new())));
        Ok(())
    }
    fn hello_facts(
        &self,
        payload: &[u8],
        now: u64,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<([u8; 64], u64), Error> {
        self.open()?;
        if payload.len() > self.local.limits.block_bytes {
            return Err(Error::TooLarge);
        }
        let expiration =
            AbsoluteTime::decode(payload.get(96..104).ok_or(Error::Truncated)?)?.as_micros();
        if expiration < now {
            return Err(Error::Deadline);
        }
        let KeyedValidity::Valid(key) =
            blocks.validate_derived(BlockType::DHT_HELLO.0, payload, None, now)?
        else {
            return Err(Error::Authentication);
        };
        Ok((key, expiration))
    }
    /// Clock-free actual original issued-provider retirement, not a timeout ACK.
    pub fn retired(&mut self, job: Job<'id>) -> Result<(), Error> {
        let i = self.job_index(job)?;
        if self.pending.rows()[i].state != frames::State::Retiring {
            return Err(Error::Conflict);
        }
        self.remove_job(i, Terminal::Retired).map(drop)
    }
    /// Stop local/peer business while preserving real issued signing debts.
    /// The caller must additionally close/drain its original native frame queues.
    pub fn close(&mut self) {
        self.closed = true;
        self.retire_external_cache();
        self.local.close();
        // No monitoring MQ remains: abandon notifications without claiming
        // their delivery or prematurely retiring issued signing tombstones.
        self.monitor_fanouts.clear();
        self.routes.clear();
        self.retries.clear();
        self.unrouted.close(&mut self.local.payloads);
        self.peers.clear();
        self.pending.retire_matching(|_| true);
        self.prune_unissued();
        self.pending.reclaim_rows();
    }

    fn open(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn peer(&self, peer: Peer<'id>) -> Result<&RoutingIdentity, Error> {
        self.peers.identity(peer)
    }
    fn job_index(&self, job: Job<'id>) -> Result<usize, Error> {
        if job.brand != self.local.brand {
            return Err(Error::InvalidInput);
        }
        let index =
            serial_index(self.pending.rows(), job.serial, |p| p.job.serial).ok_or(Error::Stale)?;
        // A serial only locates a row; it never substitutes for its complete
        // original capability, even after churn leaves gaps in this index.
        if self.pending.rows()[index].job != job {
            return Err(Error::InvalidInput);
        }
        Ok(index)
    }
    fn remove_job(
        &mut self,
        index: usize,
        terminal: Terminal,
    ) -> Result<Option<PutId<'id>>, Error> {
        let (monitor, put) = self
            .pending
            .remove(index, &mut self.local.payloads, terminal)
            .ok_or(Error::Stale)?;
        self.monitor_fanouts.settle(monitor, terminal);
        Ok(match terminal {
            Terminal::Admitted => put.and_then(|id| self.submit_put(id)),
            Terminal::Retired => None,
        })
    }
    fn prune_unissued(&mut self) {
        let fanouts = &mut self.monitor_fanouts;
        self.pending
            .prune_unissued(&mut self.local.payloads, |monitor| {
                fanouts.settle(monitor, Terminal::Retired);
            });
    }
    fn reserve_outputs<Tail>(&mut self, stage: &[Pending<'id, Tail>]) -> Result<(), Error> {
        self.pending.reserve(Charge::of(stage)?)
    }
    fn prepare_fanout(
        &mut self,
        jobs: Vec<Staged<'id>>,
        payload: &[u8],
    ) -> Result<Option<PreparedFanout<'id>>, Error> {
        if jobs.is_empty() {
            return Ok(None);
        }
        self.reserve_outputs(&jobs)?;
        let payload = self.local.payloads.prepare(payload)?;
        Ok(Some(PreparedFanout { jobs, payload }))
    }
    fn commit_fanout(&mut self, fanout: Option<PreparedFanout<'id>>) {
        if let Some(fanout) = fanout {
            let payload = self.local.payloads.store(fanout.payload);
            self.pending.commit_staged(
                fanout.jobs,
                &mut self.local.payloads,
                &payload,
                &mut self.serial,
            );
            self.local.payloads.release(payload);
        }
    }
    fn forwarding_plan(
        &self,
        key: &[u8; 64],
        visited: PeerBloom,
        hop: u16,
        replication: u16,
        entropy: &mut impl Entropy,
    ) -> Result<routing::Plan<Peer<'id>>, Error> {
        Selection::new(self.peers.local().key(), key).plan(
            &self.peers,
            visited,
            Forwarding {
                estimate: self.policy.estimate,
                hop,
                replication,
            },
            entropy,
        )
    }

    fn demultiplex(
        &self,
        options: RouteOptions,
        key: &[u8; 64],
        visited: Option<&PeerBloom>,
    ) -> bool {
        options.contains(RouteOptions::DEMULTIPLEX_EVERYWHERE)
            || Selection::new(self.peers.local().key(), key)
                .am_closest(self.peers.admitted().map(|(_, key)| key), visited)
    }
    fn group(
        &self,
        kind: u32,
        raw: Option<&[u8]>,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Filter, Error> {
        let raw = raw.filter(|s| !s.is_empty());
        let size = raw.map_or(self.limits.initial_filter_bytes, |s| s.len());
        if size > self.limits.filter_bytes {
            return Err(Error::Capacity);
        }
        let mut filter = if kind == 0 || blocks.type_capability(kind)? == TypeCapability::Absent {
            // RF_SIZE and XQUERY belong to the unknown type's codec. Retain
            // the received bytes without guessing a nonce/group layout.
            Filter::opaque(raw.unwrap_or_default())?
        } else {
            blocks.filter(kind, raw, size, nonce(entropy)?)?
        };
        filter.set_seen_limit(self.limits.opaque_seen_hashes);
        Ok(filter)
    }
}
impl<'id> NetworkOwner<'id> {
    fn put(
        &mut self,
        peer: Peer<'id>,
        put: PutMessage<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        entropy: &mut impl Entropy,
    ) -> Result<Outcome, Error> {
        // ANY is a query wildcard, never an opaque concrete PUT type.
        if put.block_type == 0 {
            return Err(Error::InvalidInput);
        }
        let expiration = put.expiration.as_micros();
        if expiration < now {
            return Ok(Outcome::Expired);
        }
        if put.payload.len() > self.local.limits.block_bytes {
            return Err(Error::Capacity);
        }
        let installed = match blocks.type_capability(put.block_type)? {
            TypeCapability::Installed => {
                // Unsupported operations, malformed blocks and resource faults
                // from a real handler cannot become an absent-type bypass.
                match blocks.validate(put.block_type, put.key, put.payload, now)? {
                    Validity::Valid => {}
                    Validity::Invalid => return Err(Error::Authentication),
                    Validity::Unsupported => return Err(Error::Unsupported),
                }
                true
            }
            TypeCapability::Absent => false,
        };
        let sender = self.peer(peer)?;
        let incoming = self.receive_block(put.into(), sender.public(), now)?;
        let (put_path, _) = incoming.paths()?;
        let options = incoming.options();
        let truncated = incoming.truncated();
        let payload = incoming.payload();
        let mut visited = PeerBloom::from_bytes(*put.peer_bloom);
        visited.insert_key(sender.key());
        let cache = installed && self.demultiplex(options, put.key, Some(&visited));
        let outputs = self
            .plan_put(
                PutMessage {
                    options,
                    peer_bloom: visited.as_bytes(),
                    truncated_peer: truncated,
                    put_path,
                    payload,
                    ..put
                },
                None,
                incoming.recorded_digest(),
                now,
                entropy,
            )?
            .into_forwarding()?;
        // An opaque PUT can still be observed with its actual selected path.
        let monitor = self.monitor_fanouts.prepare_for(
            &self.local.monitors,
            outputs.as_ref().map(PutBatch::recipients),
            Observation::Put(ipc::MonitorPut {
                options: u32::from(options.bits()),
                block_type: put.block_type,
                hop_count: u32::from(put.hop_count),
                replication: u32::from(put.desired_replication_level),
                expiration: put.expiration,
                key: put.key,
                truncated_peer: truncated,
                put_path,
                payload,
            }),
            u32::from(options.bits()),
        )?;
        let mut fanout = if let Some(batch) = outputs {
            batch.reserve(&mut self.pending)?;
            Some((batch, self.local.payloads.prepare(payload)?))
        } else {
            None
        };
        // The unchanged opaque payload may reach a peer with this block type
        // installed, but only a validated block can feed local queries or cache.
        if installed {
            let block = ValidatedBlock {
                reply: Reply {
                    key: put.key,
                    kind: put.block_type,
                    options: u32::from(options.bits()),
                    expiration,
                    payload,
                    put: put_path,
                    get: Path::empty(),
                    truncated,
                },
                hash: incoming.payload_hash(),
            };
            self.accept_block(
                &block,
                BlockOrigin::PeerPut { cache },
                now,
                blocks,
                fanout.as_mut().map(|(_, payload)| payload),
            )?;
        }
        let original = monitor.as_ref().and_then(MonitorFanout::original);
        self.monitor_fanouts.commit(monitor);
        if let Some((batch, payload)) = fanout {
            let payloads = &mut self.local.payloads;
            let payload = payloads.store(payload);
            batch.commit(
                &mut self.pending,
                payloads,
                &payload,
                original,
                &mut self.serial,
            );
            payloads.release(payload);
        }
        Ok(if installed {
            Outcome::Put
        } else {
            Outcome::OpaquePut
        })
    }
    fn result(
        &mut self,
        peer: Peer<'id>,
        result: ResultMessage<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
    ) -> Result<Outcome, Error> {
        // ANY is legal only as a requested wildcard, never as a concrete RESULT.
        if result.block_type == 0 {
            return Err(Error::InvalidInput);
        }
        let expiration = result.expiration.as_micros();
        if expiration < now {
            return Ok(Outcome::Expired);
        }
        if result.payload.len() > self.local.limits.block_bytes {
            return Err(Error::Capacity);
        }
        let installed = blocks.type_capability(result.block_type)? == TypeCapability::Installed;
        let key = if installed {
            match blocks.validate_derived(
                result.block_type,
                result.payload,
                Some(result.key),
                now,
            )? {
                KeyedValidity::Valid(key) => key,
                KeyedValidity::Invalid => return Err(Error::Authentication),
                KeyedValidity::Unsupported => return Err(Error::Unsupported),
            }
        } else {
            // Only the original routed query key is known. This is not a
            // plugin-derived key or an authenticated cache-entry association.
            *result.key
        };
        let sender = self.peer(peer)?.public();
        let incoming = self.receive_block(result.into(), sender, now)?;
        let (put, get) = incoming.paths()?;
        let block = Block {
            reserved: result.reserved,
            kind: result.block_type,
            options: incoming.options(),
            expiration,
            payload: incoming.payload(),
            truncated: incoming.truncated(),
            put,
            get,
        };
        // Snapshot original pending ownership before any terminal filter
        // verdict removes a route or local query. No output does not imply no
        // pending request: a real request can filter this candidate out.
        let matches = self.routes.matching(result.key);
        let pending = matches.clone().any(|(_, route)| route.until > now)
            || self.local.queries.iter().any(|q| q.key == *result.key);
        if !pending {
            // An independent monitor still observes the complete received
            // result. It is not cache admission or a query result, and an
            // absent handler does not acquire a validated Entry capability.
            let mut stage = Stage::default();
            self.local.stage_monitor(
                &mut stage,
                BlockNotice::Result.observation(&Reply {
                    key: &key,
                    kind: block.kind,
                    options: u32::from(block.options.bits()),
                    expiration,
                    payload: block.payload,
                    put: block.put,
                    get: block.get,
                    truncated: block.truncated,
                }),
            )?;
            self.local.output.prepare(stage)?.commit();
            return Ok(if installed {
                Outcome::UnmatchedResult
            } else {
                Outcome::OpaqueUnmatchedResult
            });
        }
        let hash = incoming.payload_hash();
        let mut outputs = Vec::new();
        enum Updates {
            Filtered(Vec<(Slot, Option<Filter>)>),
            Seen(Vec<Slot>),
        }
        let mut updates = if installed {
            Updates::Filtered(Vec::new())
        } else {
            Updates::Seen(Vec::new())
        };
        let mut charge = Charge::default();
        let mut serial = self.serial;
        for (slot, route) in matches {
            if route.until <= now
                || route.peer == peer
                || (route.kind != 0 && route.kind != result.block_type)
                || (!route.options.contains(RouteOptions::FIND_APPROXIMATE) && route.key != key)
            {
                continue;
            }
            match &mut updates {
                Updates::Filtered(updates) => {
                    let candidate = ValidatedReply::new(
                        block.kind,
                        BlockReply::new(&key, Some(&route.xquery), block.payload)
                            .with_payload_hash(&hash),
                        now,
                    );
                    let Some((evaluation, filter)) = route
                        .filter
                        .stage_reply(blocks, route.kind, candidate, &hash)?
                    else {
                        continue;
                    };
                    updates.try_reserve(1).map_err(|_| Error::Capacity)?;
                    updates.push((slot, evaluation.continuation(filter)));
                }
                Updates::Seen(slots) => {
                    // No BLOCK verdict can change the group or finish the route.
                    if !route.filter.should_record_seen(&hash)? {
                        continue;
                    }
                    slots.try_reserve(1).map_err(|_| Error::Capacity)?;
                    slots.push(slot);
                }
            }
            let frame = ResultFrame::new(result_for(&block, &route.key, route.options))?;
            charge = charge.checked_add(Charge::frame(frame.wire_len()))?;
            self.pending.check(charge)?;
            outputs.try_reserve(1).map_err(|_| Error::Capacity)?;
            let job = next_job(&mut serial, self.local.brand)?;
            outputs.push(
                frame.stage(
                    job,
                    route.peer,
                    &hash,
                    finite_add(now, self.limits.operation_lifetime_micros)?
                        .min(route.until)
                        .min(block.expiration),
                    (),
                )?,
            );
        }
        let mut fanout = self.prepare_fanout(outputs, block.payload)?;
        let reply = Reply {
            key: &key,
            kind: block.kind,
            options: u32::from(block.options.bits()),
            expiration,
            payload: block.payload,
            put: block.put,
            get: block.get,
            truncated: block.truncated,
        };
        let payload = fanout.as_mut().map(|fanout| &mut fanout.payload);
        let outcome = match updates {
            Updates::Filtered(updates) => {
                self.accept_block(
                    &ValidatedBlock { reply, hash },
                    BlockOrigin::PeerResult {
                        query_key: result.key,
                        cache: self.limits.cache_results,
                    },
                    now,
                    blocks,
                    payload,
                )?;
                self.routes.finish_replies(result.key, updates);
                Outcome::Result
            }
            Updates::Seen(slots) => {
                let seen = self.routes.prepare_seen(slots, hash)?;
                Self::accept_opaque(&mut self.local, &reply, &hash, payload)?;
                seen.apply();
                Outcome::OpaqueResult
            }
        };
        self.commit_fanout(fanout);
        Ok(outcome)
    }
    fn accept_opaque(
        local: &mut LocalOwner<'id>,
        reply: &Reply<'_>,
        hash: &[u8; 64],
        forwarded: Option<&mut PreparedPayload>,
    ) -> Result<(), Error> {
        let mut stage = Stage::default();
        let updates = local.stage_opaque_replies(&mut stage, reply, hash, forwarded)?;
        let output = local.output.prepare(stage)?;
        updates
            .prepare(&mut local.queries, local.limits.seen_hashes)?
            .apply();
        output.commit();
        Ok(())
    }
    fn accept_block(
        &mut self,
        block: &ValidatedBlock<'_>,
        origin: BlockOrigin<'_>,
        now: u64,
        blocks: &mut impl NetworkBlocks,
        mut forwarded: Option<&mut PreparedPayload>,
    ) -> Result<(), Error> {
        let (query_key, cache) = match origin {
            BlockOrigin::PeerPut { cache } => (block.reply.key, cache),
            BlockOrigin::PeerResult { query_key, cache } => (query_key, cache),
            BlockOrigin::ForeignHello => (block.reply.key, true),
        };
        // Stage fallible frames and query filters before committing any effect.
        let mut local_stage = Stage::default();
        // P2P PUT notifications belong to their separately reserved original
        // fanout; other observations can share the local result payload.
        let notice =
            (!matches!(origin, BlockOrigin::PeerPut { .. })).then_some(BlockNotice::Result);
        let updates = self.local.stage_block_replies(
            &mut local_stage,
            block,
            ReplyContext {
                query_key,
                notice,
                prepared: forwarded.as_deref_mut(),
            },
            now,
            blocks,
        )?;
        let queries = self.local.queries.len();
        let output = self.local.output.prepare(local_stage)?;
        let updates = updates.prepare(&mut self.local.queries, self.local.limits.seen_hashes)?;
        if cache {
            if let Some(cache) = &mut self.local.external_cache {
                if let Some(prepared) = forwarded {
                    cache.offer_prepared(&block.metadata(), prepared, &self.local.payloads);
                } else {
                    cache.offer(block);
                }
            } else {
                self.local
                    .cache
                    .store(block, now, &mut self.local.payloads, forwarded);
            }
        }
        updates.apply();
        output.commit();
        self.prune_ended_queries(queries);
        Ok(())
    }
}

fn result_for<'a>(
    block: &'a Block<'_>,
    requested: &'a [u8; 64],
    options: RouteOptions,
) -> ResultMessage<'a> {
    let mut message = block.result(requested);
    if options.contains(RouteOptions::RECORD_ROUTE) {
        message.options = message.options | RouteOptions::RECORD_ROUTE;
    } else {
        message.options = RouteOptions::from_bits(
            message.options.bits()
                & !(RouteOptions::RECORD_ROUTE.bits() | RouteOptions::TRUNCATED.bits()),
        );
        message.put_path = Path::empty();
        message.get_path = Path::empty();
        message.truncated_peer = None;
    }
    message
}
fn hello_block<'a>(key: &'a [u8; 64], payload: &'a [u8], expiration: u64) -> ValidatedBlock<'a> {
    ValidatedBlock {
        reply: Reply {
            key,
            kind: BlockType::DHT_HELLO.0,
            options: 0,
            expiration,
            payload,
            put: Path::empty(),
            get: Path::empty(),
            truncated: None,
        },
        hash: hash512(payload),
    }
}
fn next_job<'id>(serial: &mut u64, brand: Brand<'id>) -> Result<Job<'id>, Error> {
    *serial = serial.checked_add(1).ok_or(Error::Overflow)?;
    Ok(Job {
        brand,
        serial: *serial,
    })
}
// Local GET accepts the full u32 for the request and its monitor notice.
// Bound the requested fanout when originating a peer GET.
fn get_replication(replication: u32) -> u16 {
    replication.min(routing::MAX_REPLICATION as u32) as u16
}
fn finite_add(now: u64, delta: u64) -> Result<u64, Error> {
    now.checked_add(delta)
        .filter(|n| *n != u64::MAX)
        .ok_or(Error::Overflow)
}
fn nonce(entropy: &mut impl Entropy) -> Result<u32, Error> {
    for _ in 0..8 {
        let mut b = [0; 4];
        entropy.fill(&mut b).map_err(|_| Error::Entropy)?;
        let n = u32::from_be_bytes(b);
        if n != u32::MAX {
            return Ok(n);
        }
    }
    Err(Error::Entropy)
}
fn copy_hashes(hashes: &[[u8; 64]]) -> Result<Vec<[u8; 64]>, Error> {
    let mut out = super::reserved(hashes.len())?;
    out.extend_from_slice(hashes);
    Ok(out)
}
fn bytes(n: usize) -> Result<Vec<u8>, Error> {
    super::bytes(n)
}
fn copy(input: &[u8]) -> Result<Vec<u8>, Error> {
    super::copy(input)
}

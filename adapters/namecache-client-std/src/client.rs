use crate::{
    Cancellation, Completion, Epoch, Error, Instance, Limits, LocalReason, Loss, LossCause,
    Operation, Progress, SignedFrame, ipc, scope::Scope,
};
use gnunet_client_host::{EndpointSource, channel::Channel};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::SharedFrame,
};
use gnunet_types::Error as Fault;
use requests::{Bounds, Draft, Requests};
use std::{pin::Pin, sync::Arc, time::Duration};
use tokio::time::{Instant, Sleep};
mod io;
mod requests;
#[derive(Clone, Copy, Eq, PartialEq)]
struct Origin<'id> {
    epoch: Epoch<'id>,
    operation: Operation<'id>,
    rid: u32,
}
/// One original NAMECACHE MQ and bounded request/response storage. No private
/// Init, Resolver, thread, worker, decryption, or default success is introduced.
/// All original protocol IDs are BE32 and never reused within this owner.
pub struct Client<'id> {
    scope: Scope<'id>,
    channel: Channel<Origin<'id>>,
    clock: Arc<dyn RuntimeClock>,
    limits: Limits,
    requests: Requests<'id>,
    admission_loss: Option<(Loss<'id>, Fault)>,
    next_rid: u64,
    epoch: Option<Epoch<'id>>,
    retry: bool,
    blocked: bool,
    paused: bool,
    closed: bool,
    yield_due: bool,
    read_first: bool,
    alarm: Option<Pin<Box<Deadline>>>,
    alarm_at: Option<u64>,
    native_alarm: Option<Pin<Box<Sleep>>>,
    native_at: Option<Instant>,
}
impl<'id> Client<'id> {
    /// Set finite operation limits and subscribe to the explicit source's
    /// shared canonical clock. Opens no socket and creates no Resolver/task.
    pub fn new(
        instance: &'id Instance,
        source: EndpointSource,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let scope = Scope::new(instance)?;
        let clock = source.clock();
        let requests = Requests::new(limits.operations)?;
        Ok(Self {
            scope,
            channel: Channel::new(source, limits.framing())?,
            clock,
            limits,
            requests,
            admission_loss: None,
            next_rid: 0,
            epoch: None,
            retry: false,
            blocked: false,
            paused: false,
            closed: false,
            yield_due: false,
            read_first: false,
            alarm: None,
            alarm_at: None,
            native_alarm: None,
            native_at: None,
        })
    }
    /// Original canonical clock; cloning starts no listener or network action.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    /// Exact actual source, absent before attachment or after physical loss.
    #[must_use]
    pub const fn epoch(&self) -> Option<Epoch<'id>> {
        self.epoch
    }
    /// Current request, partial-drain, and undelivered result rows.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.requests.len()
    }
    /// Exact official RID for a live original token; no foreign/stale fallback.
    pub fn request_id(&self, operation: Operation<'id>) -> Result<u32, Error> {
        Ok(self.requests.get(self.requests.locate(operation)?)?.rid())
    }
    fn admission_now(&mut self) -> Result<u64, Error> {
        match self.clock.sample() {
            Ok(sample) => Ok(sample.now.as_micros()),
            Err(error) => {
                // Public admission methods are also source boundaries: do not
                // leave attached/partial IO alive until a later drive call.
                self.blocked = true;
                self.channel.detach();
                let report = self.invalidate(LocalReason::Lost);
                self.retry = false;
                self.paused = true;
                self.admission_loss = Some((report, error));
                Err(error.into())
            }
        }
    }
    fn rid(&self) -> Result<u32, Fault> {
        u32::try_from(self.next_rid).map_err(|_| Fault::Overflow)
    }
    fn check_outbound(&self, len: usize) -> Result<(), Fault> {
        if len > self.limits.frame_bytes {
            return Err(Fault::TooLarge);
        }
        let total = self
            .requests
            .bytes()
            .checked_add(len)
            .ok_or(Fault::Overflow)?;
        if total > self.limits.source_bytes {
            return Err(Fault::Capacity);
        }
        Ok(())
    }
    fn admission_bounds(&mut self, until: u64) -> Result<Bounds, Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if self.blocked || self.paused || self.admission_loss.is_some() {
            return Err(Fault::NotReady.into());
        }
        let now = self.admission_now()?;
        if until <= now || until == u64::MAX {
            return Err(Fault::Deadline.into());
        }
        let hard = Instant::now()
            .checked_add(Duration::from_micros(until - now))
            .ok_or(Fault::Overflow)?;
        if self.requests.is_full() {
            return Err(Fault::Capacity.into());
        }
        Ok(Bounds {
            expires: until,
            hard,
        })
    }

    fn append(&mut self, draft: Draft<'_>, until: u64) -> Result<Operation<'id>, Error> {
        let mut bounds = self.admission_bounds(until)?;
        let rid = self.rid()?;
        let wire = draft.wire(rid);
        if let ipc::Request::Cache { block, .. } = wire
            && block.len() > self.limits.block_bytes
        {
            return Err(Fault::TooLarge.into());
        }
        let len = wire.encoded_len()?;
        self.check_outbound(len)?;
        if let Some(block) = draft.unsigned_cache() {
            gnunet_namecache::Block::decode(block)?.verify_signature()?;
            // Cryptography is charged to the same original absolute deadline.
            bounds = self.admission_bounds(until)?;
        }
        let draft = draft.fit_capacity(self.limits.source_bytes - self.requests.bytes());
        let next = self.next_rid.checked_add(1).ok_or(Fault::Overflow)?;
        let operation = self.requests.insert(
            self.scope,
            draft,
            rid,
            len,
            bounds,
            self.limits.source_bytes,
        )?;
        self.next_rid = next;
        Ok(operation)
    }
    /// Submit an official lookup for an exact derived public-key hash. A result
    /// is exposed only after real signature/query/inner-outer-expiry validation.
    /// Expiration filtering and zone/name authentication belong to the caller.
    pub fn lookup(&mut self, query: &[u8; 64], until: u64) -> Result<Operation<'id>, Error> {
        self.append(Draft::Lookup(query), until)
    }
    /// Validate the carried-key signature on the complete encrypted block and
    /// submit actual CACHE. No plaintext/zone secret is accepted or decrypted.
    /// Outer expiration0 matches the official producer; inner expiry is signed.
    pub fn cache(&mut self, block: &[u8], until: u64) -> Result<Operation<'id>, Error> {
        self.append(Draft::Cache(block), until)
    }
    /// Submit a signed encrypted block using its existing shared storage.
    /// When spare capacity would exceed the source budget, keep a compact copy.
    /// Signature, deadlines and replies are checked as in [`Self::cache`].
    ///
    /// # Errors
    /// Returns the original validation, deadline or resource refusal.
    pub fn cache_shared(
        &mut self,
        block: &SharedFrame,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        self.append(Draft::CacheShared(block), until)
    }
    /// Submit the exact signed bytes already verified by the originating owner.
    /// Admission still checks the original deadline and outbound capacity.
    ///
    /// # Errors
    /// Returns the original deadline, framing or resource refusal.
    pub fn cache_signed(
        &mut self,
        block: &SignedFrame,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        self.append(Draft::CacheSigned(block), until)
    }
    /// Actual BLOCK_DELETE request. Raw response distinguishes success, missing,
    /// and failure; closing/canceling the MQ never implies cache deletion.
    pub fn delete(&mut self, query: &[u8; 64], until: u64) -> Result<Operation<'id>, Error> {
        self.append(Draft::Delete(query), until)
    }
    fn retire_request(
        &mut self,
        row: PackedSlot,
        reason: LocalReason,
    ) -> Result<Cancellation, Error> {
        let framed = self.channel.framing_mut();
        let grace = self.limits.retirement_grace;
        self.requests
            .change(row, |request| request.cancel(framed, reason, grace))
    }
    /// Suppress this original callback. No wire CANCEL exists. Partial originals
    /// retain their exact suffix until whole local write or physical MQ stop.
    pub fn cancel(&mut self, operation: Operation<'id>) -> Result<Cancellation, Error> {
        let row = self.requests.locate(operation)?;
        self.retire_request(row, LocalReason::Cancelled)
    }
    fn complete(&mut self) -> Option<Completion<'id>> {
        self.requests.complete()
    }
    fn invalidate(&mut self, reason: LocalReason) -> Loss<'id> {
        let epoch = self.epoch.take();
        let (operations, exposed) = self.requests.invalidate(reason);
        self.alarm = None;
        self.alarm_at = None;
        self.native_alarm = None;
        self.native_at = None;
        Loss {
            epoch,
            operations,
            exposed,
        }
    }
    fn lost(&mut self, cause: LossCause) -> Progress<'id> {
        self.channel.detach();
        let report = self.invalidate(LocalReason::Lost);
        self.retry = self.limits.reconnect && !self.closed && !self.blocked;
        self.paused = !self.retry;
        Progress::Lost { report, cause }
    }
    /// Physically retire the original source, preserve original local outcomes,
    /// and permit a fresh source. No old operation or encoded frame is replayed.
    pub fn reconnect(&mut self) -> Result<Progress<'id>, Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        let event = self.lost(LossCause::Requested);
        self.retry = true;
        self.paused = false;
        Ok(event)
    }
    /// Explicitly recover original canonical clock/Resolver refusal. No actual
    /// attachment or server result is implied by recovery.
    pub fn recover_ports(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if !self.blocked {
            return Err(Fault::NotReady.into());
        }
        match self.channel.recover_ports() {
            Ok(()) | Err(Error::Protocol(Fault::NotReady)) => {}
            Err(error) => return Err(error),
        }
        self.blocked = false;
        self.paused = false;
        self.retry = true;
        Ok(())
    }
    /// Stop the physical owner first without reading a clock; then retire local
    /// originals. Queued completions remain drainable. This is no wire CANCEL,
    /// cache rollback, disk fsync acknowledgement, or independent close errno.
    pub fn close(&mut self) -> Option<Loss<'id>> {
        if self.closed {
            return None;
        }
        self.channel.close();
        self.closed = true;
        self.retry = false;
        Some(self.invalidate(LocalReason::Closed))
    }
}
impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.channel.close();
    }
}

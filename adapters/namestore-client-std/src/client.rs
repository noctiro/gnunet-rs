use crate::{
    Cancellation, Control, ControlKind, ControlLoss, Epoch, Error, Instance, Kind, Limits,
    LocalReason, Loss, LossCause, Operation, Progress, SecretKey, Submission, ZoneKey, ipc,
    scope::Scope,
};
use gnunet_client_host::{EndpointSource, channel::Channel};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::OwnedFrame,
};
use gnunet_types::Error as Fault;
use operations::Operations;
use std::{pin::Pin, sync::Arc};
use tokio::time::{Instant, Sleep};
mod admission;
mod control;
mod io;
mod operations;
mod store;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    General,
    Iterator,
    Monitor,
}
pub(crate) enum StreamStart {
    Iterate,
    Monitor { iterate_first: bool, follow: bool },
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Origin<'id> {
    Request {
        epoch: Epoch<'id>,
        operation: Operation<'id>,
        rid: u32,
    },
    Control {
        epoch: Epoch<'id>,
        control: Control<'id>,
    },
}
struct StreamMeta<'id> {
    operation: Operation<'id>,
    credit: u64,
    synced: bool,
    follow: bool,
    stopping: bool,
}
struct ControlState<'id> {
    id: Control<'id>,
    kind: ControlKind,
    source: Option<OwnedFrame>,
    len: usize,
    sent: usize,
    queued: bool,
    epoch: Option<Epoch<'id>>,
    expires: u64,
    hard: Instant,
}
impl ControlState<'_> {
    fn submission(&self) -> Submission {
        if self.sent == self.len {
            Submission::Written { bytes: self.len }
        } else if self.sent > 0 {
            Submission::Partial {
                bytes: self.sent,
                total: self.len,
            }
        } else {
            Submission::Unsent
        }
    }
}
/// One original NAMESTORE general MQ. All private key/record frame buffers
/// erase on release; native writes and actual service results stay distinct.
/// Dedicated iterator/monitor wrappers reuse this driver with bounded credit.
pub struct Client<'id> {
    channel: Channel<Origin<'id>>,
    clock: Arc<dyn RuntimeClock>,
    limits: Limits,
    mode: Mode,
    stream: Option<StreamMeta<'id>>,
    control: Option<ControlState<'id>>,
    operations: Operations<'id>,
    bytes: usize,
    admission_loss: Option<(Loss<'id>, Fault)>,
    control_close: Option<Loss<'id>>,
    next_rid: u64,
    epoch: Option<Epoch<'id>>,
    retry: bool,
    blocked: bool,
    paused: bool,
    closed: bool,
    yield_due: bool,
    read_first: bool,
    input_hard: Option<Instant>,
    alarm: Option<Pin<Box<Deadline>>>,
    alarm_at: Option<u64>,
    native_alarm: Option<Pin<Box<Sleep>>>,
    native_at: Option<Instant>,
}
impl<'id> Client<'id> {
    /// Set operation limits and subscribe to the source's shared canonical
    /// clock. Operation storage grows on admission; construction opens no socket.
    pub fn new(
        instance: &'id Instance,
        source: EndpointSource,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let scope = Scope::new(instance)?;
        let operations = Operations::new(scope, limits.operations)?;
        let clock = source.clock();
        Ok(Self {
            channel: Channel::new(source, limits.framing())?,
            clock,
            limits,
            mode: Mode::General,
            stream: None,
            control: None,
            operations,
            bytes: 0,
            admission_loss: None,
            control_close: None,
            next_rid: 0,
            epoch: None,
            retry: false,
            blocked: false,
            paused: false,
            closed: false,
            yield_due: false,
            read_first: false,
            input_hard: None,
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
        self.operations.len()
    }
    /// Largest frame that fits the current operation and byte budgets.
    /// This does not sample the clock or check source readiness.
    #[must_use]
    pub fn available_frame_bytes(&self) -> usize {
        if self.operations.is_full() {
            return 0;
        }
        self.limits
            .frame_bytes
            .min(self.limits.source_bytes.saturating_sub(self.bytes))
    }
    /// Exact official RID for a live original token; no foreign/stale fallback.
    pub fn request_id(&self, operation: Operation<'id>) -> Result<Option<u32>, Error> {
        let slot = self.operations.slot(operation)?;
        Ok(self.operations.get(slot)?.request_id())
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
    fn label<'a>(&self, bytes: &'a [u8], nonempty: bool) -> Result<ipc::CString<'a>, Error> {
        if bytes.len() > self.limits.label_bytes {
            return Err(Fault::TooLarge.into());
        }
        if nonempty && bytes.is_empty() {
            return Err(Fault::InvalidInput.into());
        }
        Ok(ipc::CString::new(bytes)?)
    }
    fn hint<'a>(&self, bytes: &'a [u8]) -> Result<ipc::CString<'a>, Error> {
        if bytes.len() > self.limits.hint_bytes {
            return Err(Fault::TooLarge.into());
        }
        Ok(ipc::CString::new(bytes)?)
    }
    /// Actual filtered label lookup. It returns the service's found1/0/-1 and
    /// opaque record set without conflating loss/error with an absent label.
    pub fn lookup(
        &mut self,
        zone: &SecretKey,
        label: &[u8],
        filter: u16,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let label = self.label(label, true)?;
        let rid = self.rid()?;
        self.append(
            ipc::Request::Lookup {
                rid,
                zone: zone.view()?,
                label,
                filter,
                unused: 0,
            },
            Kind::Lookup,
            Some(zone.try_clone_secret()),
            until,
        )
    }
    /// Actual reverse delegation search for a public target in this private zone.
    /// Header-only no-results errors are retained; no missing key is fabricated.
    pub fn zone_to_name(
        &mut self,
        zone: &SecretKey,
        target: ZoneKey,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let rid = self.rid()?;
        self.append(
            ipc::Request::ZoneToName {
                rid,
                zone: zone.view()?,
                target,
            },
            Kind::ZoneToName,
            Some(zone.try_clone_secret()),
            until,
        )
    }
    /// Actual editor-hint/advisory lock acquisition/replacement and record read.
    /// This does not grant an exclusive lock or a private transaction channel.
    pub fn edit_begin(
        &mut self,
        zone: &SecretKey,
        label: &[u8],
        hint: &[u8],
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let label = self.label(label, true)?;
        let hint = self.hint(hint)?;
        let rid = self.rid()?;
        self.append(
            ipc::Request::EditBegin {
                rid,
                zone: zone.view()?,
                label,
                hint,
                reserved: 0,
            },
            Kind::EditBegin,
            None,
            until,
        )
    }
    /// Actual conditional editor-hint replacement. This is a new state-changing
    /// official RPC, independent of locally canceling an EditBegin callback.
    pub fn edit_cancel(
        &mut self,
        zone: &SecretKey,
        label: &[u8],
        hint: &[u8],
        replacement: &[u8],
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let label = self.label(label, true)?;
        let hint = self.hint(hint)?;
        let replacement = self.hint(replacement)?;
        let rid = self.rid()?;
        self.append(
            ipc::Request::EditCancel {
                rid,
                zone: zone.view()?,
                label,
                hint,
                replacement,
            },
            Kind::EditCancel,
            None,
            until,
        )
    }
    fn retire_request(
        &mut self,
        slot: PackedSlot,
        reason: LocalReason,
    ) -> Result<Cancellation, Error> {
        let retired = self.operations.retire(slot, reason, self.limits.retirement_grace, |operation| {
            let count = self.channel.framing_mut().ok_or(Fault::StaleGeneration)?
                .remove_unwritten(
                    |origin, _| matches!(origin, Origin::Request { operation: original, .. } if original == operation),
                    |_, _| {},
                );
            if count == 1 { Ok(()) } else { Err(Fault::Conflict) }
        })?;
        self.bytes = self
            .bytes
            .checked_sub(retired.released)
            .ok_or(Fault::Conflict)?;
        Ok(retired.cancellation)
    }
    /// Suppress this original callback. No wire CANCEL exists. Partial originals
    /// retain their exact suffix until whole local write or physical MQ stop.
    pub fn cancel(&mut self, operation: Operation<'id>) -> Result<Cancellation, Error> {
        let slot = self.operations.slot(operation)?;
        self.retire_request(slot, LocalReason::Cancelled)
    }
    fn invalidate(&mut self, reason: LocalReason) -> Loss<'id> {
        let epoch = self.epoch.take();
        let (operations, exposed) = self.operations.invalidate(reason);
        let control = self.control.take().map(|c| ControlLoss {
            control: c.id,
            kind: c.kind,
            submission: c.submission(),
        });
        if let Some(stream) = self.stream.as_mut() {
            stream.credit = 0;
            stream.synced = false;
        }
        self.bytes = 0;
        self.alarm = None;
        self.alarm_at = None;
        self.native_alarm = None;
        self.native_at = None;
        self.input_hard = None;
        Loss {
            epoch,
            operations,
            exposed,
            control,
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
        if self.mode != Mode::General {
            return Err(Fault::Unsupported.into());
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
    /// database/advisory rollback, fsync acknowledgement, or close errno.
    pub fn close(&mut self) -> Option<Loss<'id>> {
        self.close_with(LocalReason::Closed)
    }
    fn close_with(&mut self, reason: LocalReason) -> Option<Loss<'id>> {
        if self.closed {
            return None;
        }
        self.channel.close();
        self.closed = true;
        self.retry = false;
        Some(self.invalidate(reason))
    }
}
impl Drop for Client<'_> {
    fn drop(&mut self) {
        self.channel.close();
    }
}

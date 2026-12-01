//! One caller-driven RPS SERVICE and original shared CADET CLIENT.
use crate::ports::{HmacRank, NativeRandom};
use gnunet_cadet_host as cadet;
use gnunet_rps::{
    Action, Client, Completion, EffectId, GroupId, Peer, Retirement, RetirementCursor, Service,
    Terminal,
};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection, SocketEvent},
    clock::{Deadline, RuntimeClock},
    credentials::UnixAccess,
    framing::{Accounting, Budget, Class, Framed, Limits as FrameLimits, OwnedFrame, ReadStep},
    service::{Listener, PeerAddress, ServiceOptions, ShutdownMode},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    MessageHeader,
    rps::{ClientRequest, PeerMessage, ReplyCountProfile},
};
use std::{
    collections::VecDeque,
    fmt,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
mod types;
pub use types::{CloseCause, Error, Event, Limits, Progress, Report, Shutdown};
mod alarms;
mod apps;
mod channels;
mod effects;
mod peers;
mod sends;
mod slots;
#[cfg(all(test, unix))]
mod tests;
use channels::{Channels, Input};
use sends::PeerSends;
use slots::{NativeSlots, Slot, Timed};
struct Write<'id> {
    id: EffectId<'id>,
    origin: u64,
    hard: Instant,
    charge: usize,
    written: usize,
    completed: bool,
    admitted: bool,
}
struct App<'id> {
    client: Client<'id>,
    io: Option<Framed<u64>>,
    writes: VecDeque<Write<'id>>,
    output_bytes: usize,
    first: Option<Instant>,
    partial: Option<Instant>,
    cursor: usize,
    retire_reason: Fault,
}
impl Timed<1> for App<'_> {
    fn alarms(&self) -> [Option<Instant>; 1] {
        [if self.io.is_some() {
            self.first
                .into_iter()
                .chain(self.partial)
                .chain(self.writes.front().map(|w| w.hard))
                .min()
        } else {
            None
        }]
    }
}
struct Bound<'id> {
    group: GroupId<'id>,
    hash: [u8; 64],
    port: cadet::Port<'id>,
    retirement: Option<PortRetirement<'id>>,
}
struct PortRetirement<'id> {
    hard: Instant,
    effect: Option<EffectId<'id>>,
}
impl<'id> Bound<'id> {
    fn revoke(&mut self, hard: Instant) {
        self.retirement
            .get_or_insert(PortRetirement { hard, effect: None });
    }
    fn admit_close(&mut self, effect: EffectId<'id>, hard: Instant) {
        // The accepted close owns its own grace period. Observing a queued
        // retirement again cannot extend either phase's deadline.
        self.retirement = Some(PortRetirement {
            hard,
            effect: Some(effect),
        });
    }
    fn close_effect(&self) -> Option<EffectId<'id>> {
        self.retirement.as_ref()?.effect
    }
    fn take_close_effect(&mut self) -> Option<EffectId<'id>> {
        self.retirement.as_mut()?.effect.take()
    }
}
impl Timed<1> for Bound<'_> {
    fn alarms(&self) -> [Option<Instant>; 1] {
        [self.retirement.as_ref().map(|retirement| retirement.hard)]
    }
}
struct Closing<'id> {
    id: EffectId<'id>,
    group: GroupId<'id>,
    peer: Peer,
    written: bool,
    outcome: Option<Completion>,
}
#[derive(Clone, Copy)]
enum PendingKind<'id> {
    OpenPort(GroupId<'id>),
    ClosePort(GroupId<'id>),
    Open(cadet::Channel<'id>),
    Send(cadet::Channel<'id>),
    Destroy(cadet::Channel<'id>),
    Ack(cadet::Channel<'id>),
    Internal,
}
struct Pending<'id> {
    transmit: cadet::Transmit<'id>,
    effect: Option<EffectId<'id>>,
    admitted: bool,
    kind: PendingKind<'id>,
    hard: Instant,
    completion: Option<Completion>,
}
#[derive(Clone, Copy)]
struct Seed<'id> {
    group: GroupId<'id>,
    peer: Peer,
}
/// Actual native service owner. Both brands are borrowed from foreground-owned
/// instances; no self-reference, worker, hidden task or private RPC is added.
pub struct Server<'id, 'slots> {
    core: Service<'id>,
    cadet: cadet::Client<'id, 'slots>,
    apps: NativeSlots<App<'id>>,
    ports: NativeSlots<Bound<'id>>,
    channels: Channels<'id>,
    sends: PeerSends<'id>,
    closing: Vec<Closing<'id>>,
    close_ready: bool,
    retirements: RetirementCursor<'id>,
    pending: Option<Pending<'id>>,
    seeds: Vec<Seed<'id>>,
    seed_cursor: Option<usize>,
    random: NativeRandom,
    rank: HmacRank,
    limits: Limits,
    options: ServiceOptions,
    unix: UnixAccess,
    accept: AcceptState,
    clock: Arc<dyn RuntimeClock>,
    logical: Option<(u64, Deadline)>,
    timer: Pin<Box<Sleep>>,
    read_hard: Option<Instant>,
    forced_loss: Option<Fault>,
    next_output: u64,
    app_cursor: usize,
    peer_cursor: usize,
    listener_cursor: usize,
    class: usize,
    shutdown: Option<ShutdownMode>,
    stopped: bool,
    failed: bool,
    report: Report,
}
fn buffer(size: usize) -> Result<Vec<u8>, Fault> {
    let mut out = Vec::new();
    out.try_reserve_exact(size).map_err(|_| Fault::Capacity)?;
    out.resize(size, 0);
    Ok(out)
}
fn retry(error: &cadet::Error) -> bool {
    matches!(
        error,
        cadet::Error::Protocol(Fault::WouldBlock | Fault::NotReady | Fault::Capacity)
    )
}
impl<'id, 'slots> Server<'id, 'slots> {
    /// Own the original pure service and real shared CADET client. Construction
    /// allocates bounded metadata only; it opens no socket or listener.
    pub fn new(
        core: Service<'id>,
        cadet: cadet::Client<'id, 'slots>,
        limits: Limits,
        options: ServiceOptions,
        unix: UnixAccess,
    ) -> Result<Self, Error> {
        limits.validate()?;
        let clock = cadet.clock();
        Ok(Self {
            core,
            cadet,
            apps: NativeSlots::new(limits.clients)?,
            ports: NativeSlots::new(limits.groups)?,
            channels: Channels::new(limits.channels)?,
            sends: PeerSends::new(
                limits.peer_frames,
                limits.peer_bytes,
                limits.retirement_grace,
            ),
            closing: Vec::new(),
            close_ready: false,
            retirements: RetirementCursor::default(),
            pending: None,
            seeds: Vec::new(),
            seed_cursor: None,
            random: NativeRandom::default(),
            rank: HmacRank,
            limits,
            options,
            unix,
            accept: AcceptState::default(),
            clock,
            logical: None,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            read_hard: None,
            forced_loss: None,
            next_output: 0,
            app_cursor: 0,
            peer_cursor: 0,
            listener_cursor: 0,
            class: 0,
            shutdown: None,
            stopped: false,
            failed: false,
            report: Report::default(),
        })
    }
    /// Original shared process clock.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    /// Original main group generation; never reconstruct it from its wire hash.
    #[must_use]
    pub fn main_group(&self) -> GroupId<'id> {
        self.core.main_group()
    }
    /// True only for an actually attached MQ whose main port was fully announced.
    #[must_use]
    pub fn ready(&self) -> bool {
        !self.failed
            && self.shutdown.is_none()
            && self.cadet.epoch().is_some()
            && self.ports.values().any(|p| {
                p.group == self.core.main_group()
                    && p.retirement.is_none()
                    && self.cadet.port_announced(p.port).unwrap_or(false)
            })
    }
    /// Actual local diagnostic counters.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    fn now(&self) -> Result<u64, Error> {
        Ok(self.clock.sample()?.now.as_micros())
    }
    fn hard(&self) -> Result<Instant, Error> {
        Instant::now()
            .checked_add(self.limits.retirement_grace)
            .ok_or(Fault::Overflow.into())
    }
    fn core_result<T>(&mut self, result: Result<T, Fault>) -> Result<T, Error> {
        result.map_err(|error| match self.random.take_error() {
            Some(original) => Error::Entropy(original),
            None => error.into(),
        })
    }
    fn seed_room(&mut self, group: GroupId<'id>, peers: &[Peer]) -> Result<(), Error> {
        let mut count = 0usize;
        for (i, peer) in peers.iter().enumerate() {
            if !peers[..i].contains(peer)
                && !self
                    .seeds
                    .iter()
                    .any(|s| s.group == group && s.peer == *peer)
            {
                count = count.checked_add(1).ok_or(Fault::Overflow)?;
            }
        }
        if self
            .seeds
            .len()
            .checked_add(count)
            .is_none_or(|n| n > self.limits.seed_peers)
        {
            return Err(Fault::Capacity.into());
        }
        self.seeds.try_reserve(count).map_err(|_| Fault::Capacity)?;
        Ok(())
    }
    fn remember(&mut self, group: GroupId<'id>, peers: &[Peer]) {
        for peer in peers {
            if !self
                .seeds
                .iter()
                .any(|s| s.group == group && s.peer == *peer)
            {
                self.seeds.push(Seed { group, peer: *peer });
            }
        }
    }
    /// Admit an actual discovery observation and retain its bounded public seed
    /// fact for fresh probes after original retirement or source loss. No peer is made live.
    pub fn discover(&mut self, group: GroupId<'id>, peer: Peer) -> Result<(), Error> {
        if self.failed || self.shutdown.is_some() {
            return Err(Fault::Closed.into());
        }
        self.seed_room(group, core::slice::from_ref(&peer))?;
        if self.core.peer_closing(group, peer) {
            self.remember(group, core::slice::from_ref(&peer));
            self.seed_cursor = Some(0);
            return Ok(());
        }
        let now = self.now()?;
        let result = self
            .core
            .discover(group, peer, now, &mut self.random, &mut self.rank);
        self.core_result(result)?;
        self.remember(group, core::slice::from_ref(&peer));
        Ok(())
    }
    /// Apply a real public discovery observation to the original main group.
    pub fn discover_main(&mut self, peer: Peer) -> Result<(), Error> {
        self.discover(self.main_group(), peer)
    }
    /// Forget a discovery source's seed fact; existing actual channels are not
    /// falsely marked disconnected by loss of an unrelated discovery source.
    pub fn forget_seed(&mut self, group: GroupId<'id>, peer: Peer) {
        self.seeds.retain(|s| s.group != group || s.peer != peer);
        self.seed_cursor = None;
    }
    /// Apply actual foreground NSE-derived bounded sizes to this same group.
    pub fn resize(
        &mut self,
        group: GroupId<'id>,
        view: usize,
        sampler: usize,
    ) -> Result<(), Error> {
        if self.failed || self.shutdown.is_some() {
            return Err(Fault::Closed.into());
        }
        let now = self.now()?;
        let result = self
            .core
            .resize(group, view, sampler, now, &mut self.random);
        self.core_result(result)
    }
    /// Apply actual foreground NSE-derived main-group target sizes.
    pub fn resize_main(&mut self, view: usize, sampler: usize) -> Result<(), Error> {
        self.resize(self.main_group(), view, sampler)
    }
    /// Apply an actual foreground NSE target to every current group and to the
    /// defaults for future subgroups. This does not manufacture an estimate.
    pub fn resize_all(&mut self, view: usize, sampler: usize) -> Result<(), Error> {
        if self.failed || self.shutdown.is_some() {
            return Err(Fault::Closed.into());
        }
        let now = self.now()?;
        let result = self.core.resize_all(view, sampler, now, &mut self.random);
        self.core_result(result)
    }
    /// Same actual current-source/main-port readiness predicate as `ready`.
    #[must_use]
    pub fn initialized(&self) -> bool {
        self.ready()
    }
    fn framing(&self) -> FrameLimits {
        FrameLimits {
            frame_bytes: self.limits.frame_bytes,
            ordinary: Budget {
                frames: self.limits.output_frames,
                bytes: self.limits.output_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: self.limits.io_slice_bytes,
        }
    }
    fn channel_index(&self, channel: cadet::Channel<'id>) -> Option<Slot> {
        self.channels.find(channel)
    }
    fn peer_channel(&self, group: GroupId<'id>, peer: Peer) -> Option<Slot> {
        self.channels
            .peers(group, &peer)
            .find_map(|(slot, p)| (!p.state.revoked() && !p.state.remote_closed()).then_some(slot))
    }
    fn port_for_group(&self, group: GroupId<'id>) -> Option<Slot> {
        self.ports
            .iter()
            .find_map(|(slot, port)| (port.group == group).then_some(slot))
    }
    fn terminal(
        &mut self,
        id: EffectId<'id>,
        completion: Completion,
        admitted: bool,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let result = if admitted {
            self.core.complete_effect(id, completion)
        } else {
            match completion {
                Completion::Unsent(e) | Completion::Lost(e) => self.core.reject_effect(id, e),
                Completion::Written => return Err(Fault::Conflict.into()),
            }
        };
        observe(Event::EffectTerminal(result?));
        Ok(())
    }
    fn reject(
        &mut self,
        id: EffectId<'id>,
        error: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        self.terminal(id, Completion::Unsent(error), false, observe)
    }
    fn accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.shutdown.is_some() || !self.accept.ready() || self.apps.is_full() {
            return Poll::Pending;
        }
        for n in 0..listeners.len() {
            let i = (self.listener_cursor + n) % listeners.len();
            match listeners[i].poll_canonical_connection(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(error)) => {
                    self.listener_cursor = (i + 1) % listeners.len();
                    observe(Event::Socket(self.accept.failed(error)));
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(accepted)) => {
                    self.listener_cursor = (i + 1) % listeners.len();
                    if let Err(error) = self.admit(accepted, observe) {
                        observe(Event::AdmissionFailed(error));
                    }
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }
    fn logical(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        let target = self.core.next_deadline();
        if target != self.logical.as_ref().map(|(at, _)| *at) {
            self.logical = target
                .map(|t| {
                    Deadline::at(
                        self.clock.clone(),
                        gnunet_types::AbsoluteTime::from_micros(t),
                    )
                    .map(|d| (t, d))
                })
                .transpose()?;
        }
        if let Some((_, waiter)) = &mut self.logical
            && let Poll::Ready(result) = Pin::new(waiter).poll(cx)
        {
            result?;
            self.logical = None;
            let now = self.now()?;
            let result = self
                .core
                .round_due(now, &mut self.random, &mut self.rank)
                .map(|_| ());
            self.core_result(result)?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Stop admission. Soft waits for original IPC clients; the foreground owns
    /// its fixed overall grace and may force actual immediate closure.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) {
            self.shutdown = Some(mode);
        }
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.stopped {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if self.shutdown == Some(ShutdownMode::Immediate)
            || (self.shutdown == Some(ShutdownMode::Soft) && self.apps.is_empty())
        {
            let result = self.shutdown(&mut *observe);
            return Poll::Ready(match result.failure {
                Some(error) => Err(error),
                None if result.drained => Ok(Progress::Stopped),
                None => Err(Fault::NotReady.into()),
            });
        }
        if self.failed {
            return Poll::Ready(Err(Fault::Closed.into()));
        }
        if self.guards(observe)? || self.settle_pending(observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if self.logical(cx)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if wait.is_some_and(|until| Instant::now() >= until) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        for offset in 0..6 {
            let class = (self.class + offset) % 6;
            let result = match class {
                0 => self.poll_apps(cx, observe),
                1 => self.poll_cadet(cx, observe),
                2 => {
                    if self.effect(observe)? {
                        Poll::Ready(Ok(Progress::Activity))
                    } else {
                        Poll::Pending
                    }
                }
                3 => {
                    if self.peer_work(observe)? {
                        Poll::Ready(Ok(Progress::Activity))
                    } else {
                        Poll::Pending
                    }
                }
                4 => {
                    if self.reseed()? {
                        Poll::Ready(Ok(Progress::Activity))
                    } else {
                        Poll::Pending
                    }
                }
                _ => self.accept(cx, listeners, observe),
            };
            if result.is_ready() {
                self.class = (class + 1) % 6;
                return result;
            }
        }
        self.timer(cx, wait);
        Poll::Pending
    }
    /// Poll bounded actual work; first fatal error latches and permits only
    /// physical shutdown afterward, never reissuing an uncertain original.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let result = self.poll_inner(cx, listeners, wait, observe);
        if matches!(&result, Poll::Ready(Err(_))) {
            self.failed = true;
        }
        result
    }
    /// Cancellation-safe observation of this same owner; no hidden task is spawned.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        wait: Option<Instant>,
        mut observe: impl FnMut(Event<'id>),
    ) -> Result<Progress, Error> {
        poll_fn(|cx| self.poll(cx, listeners, wait, &mut observe)).await
    }
}
impl Drop for Server<'_, '_> {
    fn drop(&mut self) {
        let _closed = self.shutdown(|_| {});
    }
}

impl<'id, 'slots> Server<'id, 'slots> {
    /// Synchronously close original IO before retiring its retained effects.
    /// A refusal leaves metadata in this owner for another clock-free cleanup;
    /// stopped is reported only when pure and physical debts are both absent.
    pub fn shutdown(&mut self, mut observe: impl FnMut(Event<'id>)) -> Shutdown {
        self.shutdown = Some(ShutdownMode::Immediate);
        self.logical = None;
        self.seed_cursor = None;
        let mut failure = None;
        let mut pressure = None;
        let mut from = 0;
        while let Some(slot) = self.apps.next(from) {
            from = slot.after();
            if let Err(error) = self.stop_app(slot, CloseCause::Shutdown, &mut observe) {
                cleanup_error(&mut failure, &mut pressure, error);
            }
        }
        match self.cadet.close() {
            Ok(Some(report)) => {
                if let Err(error) = self.lost(report, cadet::LossCause::Requested, &mut observe) {
                    cleanup_error(&mut failure, &mut pressure, error);
                }
            }
            Ok(None) => {}
            Err(error) => cleanup_error(&mut failure, &mut pressure, error.into()),
        }
        if let Some(pending) = &mut self.pending {
            pending
                .completion
                .get_or_insert(Completion::Lost(Fault::Closed));
        }
        if let Err(error) = self.settle_pending(&mut observe) {
            cleanup_error(&mut failure, &mut pressure, error);
        }
        // Free original unadmitted payloads before requesting bounded shutdown
        // effects, so obsolete output cannot consume all close capacity.
        let queued = self.core.pending_effects();
        for _ in 0..queued {
            let Some(effect) = self.core.effect() else {
                break;
            };
            let id = effect.id;
            if let Err(error) = self.reject(id, Fault::Closed, &mut observe) {
                cleanup_error(&mut failure, &mut pressure, error);
                break;
            }
        }
        while let Some(send) = self.sends.get(0) {
            let id = send.id;
            match self.terminal(id, Completion::Unsent(Fault::Closed), true, &mut observe) {
                Ok(()) => {
                    let _removed = self.sends.remove(0);
                }
                Err(error) => {
                    cleanup_error(&mut failure, &mut pressure, error);
                    break;
                }
            }
        }
        for close in &mut self.closing {
            close.outcome.get_or_insert(Completion::Lost(Fault::Closed));
        }
        let mut from = 0;
        while let Some(slot) = self.channels.next(from) {
            from = slot.after();
            if let Err(error) = self.finish_channel(slot, &mut observe) {
                cleanup_error(&mut failure, &mut pressure, error);
            }
        }
        if let Err(error) = self.settle_all_closing(&mut observe) {
            cleanup_error(&mut failure, &mut pressure, error);
        }
        let mut from = 0;
        while let Some(slot) = self.ports.next(from) {
            from = slot.after();
            let id = self.ports.get(slot).and_then(Bound::close_effect);
            if let Some(id) = id
                && let Err(error) =
                    self.terminal(id, Completion::Unsent(Fault::Closed), true, &mut observe)
            {
                cleanup_error(&mut failure, &mut pressure, error);
                continue;
            }
            let _removed = self.ports.remove(slot);
        }
        if let Err(error) = self.core.shutdown() {
            cleanup_error(&mut failure, &mut pressure, error.into());
        }
        let queued = self.core.pending_effects();
        for _ in 0..queued {
            let Some(effect) = self.core.effect() else {
                break;
            };
            let id = effect.id;
            if let Err(error) = self.reject(id, Fault::Closed, &mut observe) {
                cleanup_error(&mut failure, &mut pressure, error);
                break;
            }
        }
        // Previously full admitted sinks now released their real original work.
        // Retry only the closing algorithm, without sampling a clock or new IO.
        if !self.core.is_quiescent() {
            if let Err(error) = self.core.shutdown() {
                cleanup_error(&mut failure, &mut pressure, error.into());
            }
            let queued = self.core.pending_effects();
            for _ in 0..queued {
                let Some(effect) = self.core.effect() else {
                    break;
                };
                let id = effect.id;
                if let Err(error) = self.reject(id, Fault::Closed, &mut observe) {
                    cleanup_error(&mut failure, &mut pressure, error);
                    break;
                }
            }
        }
        let mut from = 0;
        while let Some(slot) = self.apps.next(from) {
            from = slot.after();
            if let Err(error) = self.stop_app(slot, CloseCause::Shutdown, &mut observe) {
                cleanup_error(&mut failure, &mut pressure, error);
            }
        }
        let drained = self.apps.is_empty()
            && self.channels.is_empty()
            && self.ports.is_empty()
            && self.sends.is_empty()
            && self.closing.is_empty()
            && self.pending.is_none()
            && self.cadet.epoch().is_none()
            && self.core.is_quiescent();
        self.stopped = drained;
        if !drained && failure.is_none() {
            failure = pressure.or(Some(Fault::NotReady.into()));
        }
        Shutdown {
            report: self.report,
            failure,
            drained,
        }
    }
}

// Pure backpressure can be satisfied by the original physical retirements in
// this same call. Irrecoverable/native causes remain independent even if the
// eventual resource postcondition succeeds.
fn cleanup_error(failure: &mut Option<Error>, pressure: &mut Option<Error>, error: Error) {
    if matches!(
        &error,
        Error::Protocol(Fault::Capacity | Fault::WouldBlock | Fault::NotReady)
    ) {
        if pressure.is_none() {
            *pressure = Some(error);
        }
    } else if failure.is_none() {
        *failure = Some(error);
    }
}

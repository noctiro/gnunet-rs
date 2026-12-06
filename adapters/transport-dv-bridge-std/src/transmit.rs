//! Concrete actual actor/common-Job/native composition, no second Flow engine.
use super::*;
use gnunet_types::Entropy;

/// Original common-transmit packet and immutable actual budget. Only this real
/// bridge constructs it after matching its installed actually usable Actor path.
pub struct VirtualIntent<'id> {
    id: engine::VirtualId,
    path: engine::PathId,
    route: gnunet_transport::dv::routes::RouteId<'id>,
    target: PeerId,
    bypass: bool,
    policy: runtime::SendPolicy,
    budget: runtime::Budget,
    wire_bytes: usize,
}
impl<'id> VirtualIntent<'id> {
    /// Exact original budget for the one shared actual DV stamp allocator.
    pub fn budget(&self) -> runtime::Budget {
        self.budget
    }
    /// Actual final target, not an invented direct queue.
    pub const fn target(&self) -> PeerId {
        self.target
    }

    /// Whether this prepared packet fits the current Actor output budget.
    /// This reserves neither memory nor a durable stamp.
    pub(super) fn output_ready<const N: usize>(
        &self,
        actor: &Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<bool, Error> {
        if actor.send_material_pending(self.target) {
            return Ok(false);
        }
        match actor.check_output_capacity(self.wire_bytes) {
            Ok(()) => Ok(true),
            Err(Protocol::Capacity) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}
/// Fixed facts for the exact original Actor-to-native transfer association.
/// This copy contains no owner/callback token and changes no runtime decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendDiagnostic {
    /// Actual native queue admission was reported for this original transfer.
    pub queued: bool,
    /// Actual positive native IPC bytes were reported on that original owner.
    pub exposed: bool,
    /// The original local packet/source outcome was applied to the Actor.
    pub notified: bool,
    /// The complete original transfer had a successful local1210 outcome.
    pub written: bool,
    /// Original Actor output metadata was actually taken after termination.
    pub actor_finished: bool,
    /// Exact original Engine transfer facts, absent if no longer retained there.
    pub engine: Option<engine::TransferDiagnostic>,
}
/// Actual original Actor admission, not physical write or remote processing.
pub enum SendVirtual<'id> {
    /// This SAME common packet/attempt was admitted to actual Actor processing.
    Submitted(Token<'id>),
    /// Actual zero-admission refusal, including its original opaque metadata.
    Deferred(runtime::Refused<Origin>),
}
impl<'id> Bridge<'id> {
    /// Copy one exact original output association without borrowing the Actor,
    /// sampling a clock, rerunning preflight or granting mutable owner authority.
    /// A foreign/unstaged token returns None, and unavailable diagnostics do not
    /// alter any original failure, progress or retirement obligation.
    pub fn output_diagnostic(&self, server: &Server, token: Token<'id>) -> Option<SendDiagnostic> {
        let send = self.sends.iter().find(|send| send.actor == token)?;
        Some(SendDiagnostic {
            queued: send.queued,
            exposed: send.exposed,
            notified: send.notified,
            written: send.written,
            actor_finished: send.actor_finished,
            engine: server.dv_transfer_diagnostic(&send.native),
        })
    }
    /// Exact parent Job mono deadline uses Owner Clock's ORIGINAL mono0 native
    /// epoch. No new now/UTC offset is invented when a packet waits for range IO.
    pub fn prepare_virtual<const N: usize>(
        &self,
        server: &Server,
        actor: &Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<Option<VirtualIntent<'id>>, Error> {
        self.check_active(server, actor.epoch_id())?;
        let Some(packet) =
            server.dv_virtual_packet_where(|packet| !actor.send_material_pending(packet.target))
        else {
            return Ok(None);
        };
        let generation = packet.path();
        let path = self
            .paths
            .get(&packet.target)
            .filter(|p| p.id == generation)
            .ok_or(Protocol::Stale)?;
        let hard = server
            .dv_native_deadline(&self.source, packet.until)?
            .min(path.hard);
        if Instant::now() >= hard {
            return Ok(None);
        }
        if packet.bytes.len() > path.mtu.inner() {
            return Err(Protocol::Conflict.into());
        }
        Ok(Some(VirtualIntent {
            id: packet.id(),
            path: generation,
            route: path.route,
            target: packet.target,
            bypass: packet.without_fc,
            policy: path.policy,
            wire_bytes: packet.bytes.len() + path.mtu.overhead(),
            budget: runtime::Budget {
                until: actor.identity().expiration(),
                hard,
            },
        }))
    }
    /// Submit with a stamp already consumed from the original durable range.
    /// The shared session obtains it through its host port immediately before
    /// this call; a numeric wire scalar alone does not establish durability.
    pub fn send_virtual<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        original: VirtualIntent<'id>,
        stamp: u64,
        entropy: &mut impl Entropy,
    ) -> Result<SendVirtual<'id>, Error> {
        self.check_active(server, actor.epoch_id())?;
        original.budget.check_native()?;
        if server.dv_virtual_canceled(&original.id)
            || !self.paths.get(&original.target).is_some_and(|p| {
                p.id == original.path && p.route == original.route && p.policy == original.policy
            })
        {
            return Err(Protocol::Stale.into());
        }
        let options = runtime::SendOptions {
            target: original.target,
            stamp,
            without_fc: original.bypass,
            original: Some(original.budget),
            route: Some(original.route),
            policy: original.policy,
        };
        let result = server.dv_try_virtual(&original.id, |lease, frame| {
            actor.send_with_options(options, Origin::Outbound(lease), frame, entropy)
        })?;
        Ok(match result {
            Ok(id) => SendVirtual::Submitted(id),
            Err(original) => SendVirtual::Deferred(original),
        })
    }
    /// Stage the immutable real Actor output as ONE existing direct Job. All
    /// chunks/reliability use transmit_job and the same queue serial. The actual
    /// NativeObserver, not staging, reports Actor.queued before any physical IO.
    pub fn queue_output<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        token: Token<'id>,
        times: Times,
    ) -> Result<Queued, TaskFailure> {
        self.check_task_source(server, actor.epoch_id(), times)?;
        if self
            .parent_retired(server.engine(), actor, token)
            .map_err(TaskFailure::source)?
        {
            self.cancel_parent(server, actor, token)
                .map_err(TaskFailure::source)?;
            return Ok(Queued::Retired);
        }
        if self.sends.iter().any(|s| s.actor == token) {
            return Ok(Queued::AlreadyStaged);
        }
        try_reserve_bounded(&mut self.sends, self.limits.outputs, 1)
            .map_err(|error| TaskFailure::deferred(error.into()))?;
        let (native, budget) = actor
            .try_stage_output(token, |output| {
                let queue = self
                    .neighbours
                    .queue_for(output.neighbour)
                    .ok_or_else(|| TaskFailure::task(Protocol::Stale.into()))?;
                let native = server
                    .dv_enqueue_output(
                        &self.source,
                        queue,
                        output.frame,
                        output.without_fc,
                        output.budget.hard,
                        times,
                    )
                    .map_err(task_failure::enqueue)?;
                Ok::<_, TaskFailure>((native, output.budget))
            })
            .map_err(task_failure::actor)??;
        self.sends.push(Send {
            actor: token,
            native,
            queued: false,
            exposed: false,
            notified: false,
            written: false,
            actor_finished: false,
            budget,
        });
        Ok(Queued::Staged)
    }
    /// Check the exact shared Engine epoch and time before interpreting any
    /// synchronous per-task admission refusal. There is no await or replacement
    /// source between this check and the original enqueue/delivery attempt.
    pub(super) fn check_task_source(
        &self,
        server: &Server,
        actor: runtime::EpochId<'id>,
        times: Times,
    ) -> Result<(), TaskFailure> {
        self.check_active(server, actor)
            .map_err(|error| TaskFailure::source(error.into()))?;
        server
            .engine()
            .validate_times(times)
            .map_err(|error| TaskFailure::source(error.into()))
    }
    /// Observe ONLY real packet/source facts. Ordinary native queue/exposure
    /// callbacks have already run synchronously through the server turn.
    pub fn settle_send<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<Option<SendProgress<'id>>, Error> {
        self.check_binding(server, actor.epoch_id())?;
        if self.sends.is_empty() {
            return Ok(None);
        }
        for _ in 0..self.sends.len() {
            let i = self.send_cursor % self.sends.len();
            self.send_cursor = self.send_cursor.wrapping_add(1);
            if self.sends[i].notified || self.sends[i].actor_finished {
                continue;
            }
            let state = server.dv_transfer_state(&self.sends[i].native)?;
            let token = self.sends[i].actor;
            let Some(outcome) = state.outcome else {
                continue;
            };
            if outcome == engine::TransferOutcome::Incomplete && !self.sends[i].queued {
                // Positive original chunk facts cannot be relabelled unsent
                // when their native admission observation is missing.
                return Err(Protocol::Conflict.into());
            }
            let result = if !self.sends[i].queued {
                // No real native admission was reported; retire the original
                // common Job/source before confirming actor's unsent outcome.
                server.dv_retire_transfer(&self.sends[i].native)?;
                actor.cancel(token)
            } else {
                match outcome {
                    engine::TransferOutcome::Written => {
                        self.sends[i].written = true;
                        actor.written(token)
                    }
                    engine::TransferOutcome::Unsent => return Err(Protocol::Conflict.into()),
                    engine::TransferOutcome::Incomplete
                    | engine::TransferOutcome::Failed(_)
                    | engine::TransferOutcome::SourceLost => {
                        server.dv_retire_transfer(&self.sends[i].native)?;
                        actor.output_lost(token, Some(state.exposed))
                    }
                }
            };
            self.sends[i].notified = true;
            result?;
            return Ok(Some(SendProgress {
                token,
                physical: state,
            }));
        }
        Ok(None)
    }
    /// Retire the exact original output. Unknown native chunks require the
    /// same physical source's closure; settled incomplete work preserves it.
    /// No protocol CANCEL or complete packet write is invented.
    pub fn retire_output<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        token: Token<'id>,
    ) -> Result<(), Error> {
        self.check_binding(server, actor.epoch_id())?;
        actor.retirement(token)?;
        let i = self
            .sends
            .iter()
            .position(|s| s.actor == token)
            .ok_or(Protocol::Stale)?;
        let state = server.dv_transfer_state(&self.sends[i].native)?;
        if state.outcome == Some(engine::TransferOutcome::Written) {
            self.sends[i].written = true;
            actor.written(token)?;
        } else {
            server.dv_retire_transfer(&self.sends[i].native)?;
            let actual = server.dv_transfer_state(&self.sends[i].native)?;
            actor.output_lost(token, Some(actual.exposed))?;
        }
        self.sends[i].notified = true;
        Ok(())
    }
    /// Consume actual Actor completion, then release only the SAME original
    /// virtual attempt's local ACK gate. Reliable remote coverage remains the
    /// original Book's concern and causes a fresh BOX nonce on a true retry.
    pub fn finish_output<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        token: Token<'id>,
    ) -> Result<runtime::OutputFinished<'id, Origin>, Error> {
        self.check_binding(server, actor.epoch_id())?;
        // Native retirement must not cancel a still-working Actor output.
        if actor.output_state(token)? != runtime::OutputProgress::Finished {
            return Err(Protocol::NotReady.into());
        }
        if actor.output_outcome(token)?.is_none() {
            return Err(Protocol::Conflict.into());
        }
        let send = self.sends.iter().position(|s| s.actor == token);
        if let Some(i) = send
            && !self.sends[i].queued
        {
            if server.dv_transfer_state(&self.sends[i].native)?.outcome
                == Some(engine::TransferOutcome::Written)
            {
                // Preserve the positive native fact and the original Actor
                // owner when its queue-admission observation is missing.
                return Err(Protocol::Conflict.into());
            }
            // The common Job may finish while frames, SendRows and grants
            // remain staged. Any refusal here leaves completion in the Actor.
            server.dv_retire_transfer(&self.sends[i].native)?;
        }
        let output = actor.try_take_output_finished(token, |origin| match origin {
            Some(Origin::Outbound(original)) => match server.dv_finish_virtual(original) {
                Ok(()) => Ok(None),
                Err(refused) => Err((refused.reason, Some(Origin::Outbound(refused.value)))),
            },
            other => Ok(other),
        })??;
        if let Some(i) = send {
            self.sends[i].actor_finished = true;
        }
        // Independent Engine metadata reclamation belongs to reap_transfers;
        // it cannot turn this completed ownership handoff into a lost result.
        Ok(output)
    }
    pub(super) fn parent_retired<const N: usize>(
        &self,
        engine: &gnunet_transport::Engine,
        actor: &Actor<'id, '_, '_, '_, '_, N>,
        token: Token<'id>,
    ) -> Result<bool, Error> {
        Ok(match actor.output_origin(token)? {
            Some(Origin::Outbound(parent)) => engine.dv_virtual_canceled(&parent.id()),
            _ => false,
        })
    }
    pub(super) fn cancel_parent<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        token: Token<'id>,
    ) -> Result<(), Error> {
        actor.cancel(token)?;
        if let Some(i) = self.sends.iter().position(|s| s.actor == token) {
            server.dv_retire_transfer(&self.sends[i].native)?;
            let actual = server.dv_transfer_state(&self.sends[i].native)?;
            if actor.output_state(token)? == runtime::OutputProgress::Retiring {
                if actual.outcome == Some(engine::TransferOutcome::Written) {
                    self.sends[i].written = true;
                    actor.written(token)?;
                } else {
                    actor.output_lost(token, Some(actual.exposed))?;
                }
            }
            self.sends[i].notified = true;
        }
        Ok(())
    }
    /// Cancel one exact original admitted Actor output whose CORE Job retired.
    /// Processing/ready work is really canceled; earlier native queue/partial
    /// work is physically retired on that same MQ, never reported as unsent.
    /// No clock, cloned payload, replacement source or wire CANCEL is required.
    pub(super) fn cancel_retired<const N: usize>(
        &mut self,
        server: &mut Server,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<bool, Error> {
        let mut selected = None;
        for token in actor.output_tokens() {
            if matches!(
                actor.output_state(token)?,
                runtime::OutputProgress::Retiring | runtime::OutputProgress::Finished
            ) {
                continue;
            }
            if self.parent_retired(server.engine(), actor, token)? {
                selected = Some(token);
                break;
            }
        }
        if let Some(token) = selected {
            self.cancel_parent(server, actor, token)?;
            return Ok(true);
        }
        Ok(false)
    }
    /// Retire local written/reliability metadata only when BOTH actual native
    /// result and original Job/remote ACK debt ended. No ACK is synthesized.
    pub fn reap_transfers(&mut self, server: &mut Server) -> Result<(), Error> {
        let mut i = 0;
        while i < self.sends.len() {
            if !self.sends[i].actor_finished {
                i += 1;
                continue;
            }
            let state = server.dv_transfer_state(&self.sends[i].native)?;
            if state.job_pending || state.outcome.is_none() {
                i += 1;
                continue;
            }
            match server.dv_take_transfer(self.sends[i].native.clone()) {
                Ok(_) => {
                    self.sends.swap_remove(i);
                }
                Err(r) if r.reason == Protocol::NotReady => {
                    i += 1;
                }
                Err(r) => return Err(r.reason.into()),
            }
        }
        Ok(())
    }
}
impl Bridge<'_> {
    /// Same parent/path/source is still locally eligible. This is not a new
    /// route or durability fact; actual Actor rechecks exact original route.
    pub fn intent_live(&self, server: &Server, intent: &VirtualIntent<'_>) -> bool {
        self.active
            && !self.closing
            && Instant::now() < intent.budget.hard
            && !server.dv_virtual_canceled(&intent.id)
            && self
                .paths
                .get(&intent.target)
                .is_some_and(|p| p.id == intent.path)
    }
}

//! Progress and retirement of one source's original input and output.

use crate::{
    Actor, Bridge, Cause, Error, Protocol, Queued, Receive, TaskFailure, TaskFailureScope,
};
use gnunet_transport::{Signer, Times};
use gnunet_transport_dv_runtime_host::{InputProgress, OutputProgress, Token};
use gnunet_transport_ipc_host::Server;
use std::{borrow::BorrowMut, fmt};

/// Active source authority. Only admission needs times or signing context.
pub trait ActivePort {
    /// The host's original error, including classified bridge failures.
    type Error: From<Error> + From<TaskFailure>;
    /// The host's validation signer.
    type Signer: Signer;

    /// Borrow the original server for clock-free task settlement.
    fn server(&mut self) -> Result<&mut Server, Self::Error>;

    /// Sample or lend the checked times for active work in this source.
    fn times(&mut self) -> Result<Times, Self::Error>;

    /// Lend the active server, times and signer for one original delivery.
    fn delivery(
        &mut self,
    ) -> Result<(Times, &mut Server, impl BorrowMut<Self::Signer>), Self::Error>;
}

/// The active ports of a host that has already sampled its clocks.
pub struct Active<'turn, S> {
    server: &'turn mut Server,
    times: Times,
    signer: &'turn mut S,
}

impl<'turn, S: Signer> Active<'turn, S> {
    /// Lend this turn's original server, times and validation authority.
    pub fn new(server: &'turn mut Server, times: Times, signer: &'turn mut S) -> Self {
        Self {
            server,
            times,
            signer,
        }
    }
}

impl<S: Signer> ActivePort for Active<'_, S> {
    type Error = Failure;
    type Signer = S;

    fn server(&mut self) -> Result<&mut Server, Self::Error> {
        Ok(self.server)
    }

    fn times(&mut self) -> Result<Times, Self::Error> {
        Ok(self.times)
    }

    fn delivery(&mut self) -> Result<(Times, &mut Server, impl BorrowMut<S>), Self::Error> {
        Ok((self.times, &mut *self.server, &mut *self.signer))
    }
}

/// A source failure from a bridge operation or a classified task attempt.
#[derive(Debug)]
pub enum Failure {
    /// An original bridge failure.
    Bridge(Error),
    /// An original task failure that requires source retirement.
    Task(TaskFailure),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Bridge(error)
    }
}

impl From<TaskFailure> for Failure {
    fn from(error: TaskFailure) -> Self {
        Self::Task(error)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bridge(error) => fmt::Display::fmt(error, out),
            Self::Task(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Bridge(error) => Some(error),
            Self::Task(error) => Some(error),
        }
    }
}

/// Bring direct neighbours up to date before projecting the actor's paths.
/// A transient refusal leaves the exact current observations available to retry.
pub fn sync_topology<'id, const N: usize>(
    bridge: &mut Bridge<'id>,
    actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    server: &mut Server,
    times: Times,
) -> Result<bool, Error> {
    let neighbours = match bridge.sync_neighbours(server, actor, times) {
        Ok(changed) => changed,
        Err(error) if is_backpressure(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    match bridge.sync_paths(server, actor, times) {
        Ok(paths) => Ok(neighbours || paths),
        Err(error) if is_backpressure(&error) => Ok(neighbours),
        Err(error) => Err(error),
    }
}

/// Admit or retire one retained ingress frame. Backpressure leaves the same
/// frame with its original queue; it does not count as progress.
pub fn receive<'id, const N: usize>(
    bridge: &mut Bridge<'id>,
    actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    server: &mut Server,
    times: Times,
    refused: impl FnOnce(&gnunet_transport_dv_runtime_host::Error),
) -> Result<bool, Error> {
    match bridge.receive_one(server, actor, times) {
        Ok(Receive::Admitted(_) | Receive::Expired { .. } | Receive::Discarded { .. }) => Ok(true),
        Ok(Receive::Empty) => Ok(false),
        Ok(Receive::Deferred(actual)) => {
            if actual.disposition
                != gnunet_transport_dv_runtime_host::InputRefusalDisposition::Deferred
            {
                refused(&actual.error);
            }
            Ok(false)
        }
        Err(error) if is_backpressure(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// One completed pass over the task lane.
#[must_use]
pub enum Progress {
    /// No task settled or advanced in this pass.
    Idle,
    /// An original task was delivered, queued or settled locally.
    Advanced,
    /// Only the refused original task was cancelled; its real debts remain.
    Retired(TaskFailure),
}

/// Cursors for one adopted source. No clock or engine ports are owned.
#[derive(Default)]
pub struct Tasks {
    input: usize,
    output: usize,
}

impl Tasks {
    /// Settle one actor input, or deliver one using the original active signer.
    pub fn input<'id, const N: usize, P: ActivePort>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        port: &mut P,
    ) -> Result<Progress, P::Error> {
        self.input_with(bridge, actor, |bridge, actor, token| {
            let (times, server, mut signer) = port.delivery()?;
            match bridge.deliver(server, actor, token, times, signer.borrow_mut()) {
                Ok(_) => Ok(Progress::Advanced),
                Err(error) => cancel_task(actor, token, error),
            }
        })
    }

    /// Queue, retire or consume one actor output and its original native receipt.
    pub fn output<'id, const N: usize, P: ActivePort>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        port: &mut P,
    ) -> Result<Progress, P::Error> {
        let Some((token, progress)) = self.next_output(actor, true) else {
            return Ok(Progress::Idle);
        };
        if progress == OutputProgress::Ready {
            let times = port.times()?;
            return match bridge.queue_output(port.server()?, actor, token, times) {
                Ok(Queued::Staged | Queued::Retired) => Ok(Progress::Advanced),
                Ok(Queued::AlreadyStaged) => Ok(Progress::Idle),
                Err(error) => cancel_task(actor, token, error),
            };
        }
        Ok(settle_output(
            bridge,
            actor,
            port.server()?,
            token,
            progress,
        )?)
    }

    fn input_with<'id, 'source, 'pils, 'slots, 'out, E: From<Error>, const N: usize>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, 'source, 'pils, 'slots, 'out, N>,
        mut deliver: impl FnMut(
            &mut Bridge<'id>,
            &mut Actor<'id, 'source, 'pils, 'slots, 'out, N>,
            Token<'id>,
        ) -> Result<Progress, E>,
    ) -> Result<Progress, E> {
        let count = actor.input_states().len();
        let mut result = Progress::Idle;
        scan_inputs::<E>(&mut self.input, count, |index| {
            // A mutation ends the scan; a refusal cannot hide a later row.
            let (token, progress) = actor
                .input_states()
                .nth(index)
                .ok_or_else(|| Error::from(Protocol::Stale))?;
            result = match progress {
                InputProgress::Finished => match bridge.finish_input(actor, token) {
                    Ok(()) => Progress::Advanced,
                    Err(error) if is_backpressure(&error) => Progress::Idle,
                    Err(error) => return Err(error.into()),
                },
                InputProgress::DeliveryReady => deliver(bridge, actor, token)?,
                _ => Progress::Idle,
            };
            Ok(!matches!(result, Progress::Idle))
        })?;
        Ok(result)
    }

    fn next_output<'id, const N: usize>(
        &mut self,
        actor: &Actor<'id, '_, '_, '_, '_, N>,
        admit: bool,
    ) -> Option<(Token<'id>, OutputProgress)> {
        let mut cursor = self.output;
        let (token, progress) = actor.next_output(&mut cursor)?;
        if !admit && progress == OutputProgress::Ready {
            return None;
        }
        self.output = cursor;
        Some((token, progress))
    }

    /// Settle original native send/FC facts and reap retired common transfers.
    pub fn settle<'id, const N: usize>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        server: &mut Server,
    ) -> Result<bool, Error> {
        let sent = bridge.settle_send(server, actor)?.is_some();
        let received = release_input(bridge, server)?;
        bridge.reap_transfers(server)?;
        Ok(sent || received)
    }

    /// Advance the original closing source without new work or a clock.
    /// The host must still join the actor before detaching the bridge.
    pub fn drain<'id, const N: usize>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        server: &mut Server,
    ) -> Result<bool, Error> {
        let mut first = None;
        let changed = self.drain_with(bridge, actor, server, |error| {
            first.get_or_insert(error);
        });
        first.map_or(Ok(changed), Err)
    }

    /// Advance all independent closing debts and report each original failure.
    pub fn drain_with<'id, const N: usize>(
        &mut self,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        server: &mut Server,
        mut observe: impl FnMut(Error),
    ) -> bool {
        if !bridge.closing {
            observe(Protocol::NotReady.into());
            return false;
        }
        if let Err(error) = bridge.check_binding(server, actor.epoch_id()) {
            observe(error.into());
            return false;
        }
        let mut changed = false;
        let mut record = |result| match result {
            Ok(actual) => changed |= actual,
            Err(error) => observe(error),
        };
        if let Some((token, progress)) = self.next_output(actor, false) {
            record(
                settle_output(bridge, actor, server, token, progress)
                    .map(|progress| matches!(progress, Progress::Advanced)),
            );
        }
        record(
            self.input_with(bridge, actor, |_, _, _| Ok::<_, Error>(Progress::Idle))
                .map(|progress| matches!(progress, Progress::Advanced)),
        );
        record(bridge.settle_send(server, actor).map(|row| row.is_some()));
        record(release_input(bridge, server));
        record(bridge.reap_transfers(server).map(|()| false));
        record(
            server
                .dv_discard_unadmitted_source(bridge.source())
                .map_err(Into::into),
        );
        record(
            server
                .dv_discard_virtual_source(bridge.source())
                .map_err(Into::into),
        );
        changed
    }
}

fn release_input(bridge: &mut Bridge<'_>, server: &mut Server) -> Result<bool, Error> {
    match bridge.release_input(server) {
        Ok(actual) => Ok(actual.is_some()),
        Err(error) if is_backpressure(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

fn settle_output<'id, const N: usize>(
    bridge: &mut Bridge<'id>,
    actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    server: &mut Server,
    token: Token<'id>,
    progress: OutputProgress,
) -> Result<Progress, Error> {
    match progress {
        OutputProgress::Finished => {
            let _actual = bridge.finish_output(server, actor, token)?;
        }
        OutputProgress::Retiring => bridge.retire_output(server, actor, token)?,
        _ => return Ok(Progress::Idle),
    }
    Ok(Progress::Advanced)
}

fn cancel_task<'id, E: From<TaskFailure>, const N: usize>(
    actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    token: Token<'id>,
    mut error: TaskFailure,
) -> Result<Progress, E> {
    match error.scope {
        TaskFailureScope::Deferred => Ok(Progress::Idle),
        TaskFailureScope::Source => Err(error.into()),
        TaskFailureScope::Task => {
            if let Err(cleanup) = actor.cancel(token) {
                error.scope = TaskFailureScope::Source;
                error.error.cleanup.get_or_insert(Cause::Actor(cleanup));
                return Err(error.into());
            }
            Ok(Progress::Retired(error))
        }
    }
}

/// A transient refusal with no independent cleanup failure.
pub fn is_backpressure(error: &Error) -> bool {
    error.cleanup.is_none()
        && matches!(
            error.cause,
            Cause::Protocol(Protocol::Capacity | Protocol::WouldBlock | Protocol::NotReady)
        )
}

fn scan_inputs<E>(
    cursor: &mut usize,
    count: usize,
    mut visit: impl FnMut(usize) -> Result<bool, E>,
) -> Result<bool, E> {
    if count == 0 {
        return Ok(false);
    }
    let mut index = if *cursor < count {
        *cursor
    } else {
        *cursor % count
    };
    for _ in 0..count {
        *cursor = if index + 1 == count { 0 } else { index + 1 };
        if visit(index)? {
            return Ok(true);
        }
        index = *cursor;
    }
    Ok(false)
}

#[cfg(test)]
mod tests;

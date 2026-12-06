//! Native server turns and synchronous handoff of original DV callbacks.
use super::*;
use gnunet_transport_ipc_host::{AddressStore, NativeTurn, Step, TurnProgress};
use gnunet_types::Entropy;
use std::task::{Context, Poll};

impl<'id> Bridge<'id> {
    /// Drive one selected operation through the attached DV observer.
    /// A parent retirement can interrupt the turn before its server receipt.
    // Accept the deployment's concrete ports without allocating or dispatching
    // through a separate object on each socket operation.
    pub fn poll_native<S: Signer, E: Entropy, A: AddressStore, const N: usize>(
        &mut self,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
        cx: &mut Context<'_>,
        mut turn: NativeTurn<'_, S, E, A>,
    ) -> Poll<Result<TurnProgress, Error>> {
        self.check_active(turn.server, actor.epoch_id())?;
        if self.cancel_retired(turn.server, actor)? {
            return Poll::Ready(Ok(TurnProgress::Cleanup));
        }
        let mut observer = Observer {
            bridge: self,
            actor,
            failure: None,
            cleanup: None,
            retire: None,
        };
        let result = turn.poll_observed(cx, &mut observer);
        observer.finish(turn.server, result)
    }
}

struct Observer<'a, 'id, 'source, 'pils, 'slots, 'out, const N: usize> {
    bridge: &'a mut Bridge<'id>,
    actor: &'a mut Actor<'id, 'source, 'pils, 'slots, 'out, N>,
    failure: Option<runtime::Error>,
    cleanup: Option<Protocol>,
    retire: Option<Token<'id>>,
}
impl<const N: usize> Observer<'_, '_, '_, '_, '_, '_, N> {
    /// Consume this synchronous observation before another native operation.
    /// All poll entrances use the same original-parent retirement and error
    /// precedence; no observer borrow, task or receipt survives this handoff.
    fn finish(
        self,
        server: &mut Server,
        result: Poll<Result<Step, Protocol>>,
    ) -> Poll<Result<TurnProgress, Error>> {
        if let Some(token) = self.retire {
            return Poll::Ready(
                self.bridge
                    .cancel_parent(server, self.actor, token)
                    .map(|()| TurnProgress::Cleanup),
            );
        }
        finish_observation(
            result.map(|result| result.map(TurnProgress::Settled)),
            self.failure,
            self.cleanup,
        )
    }
}
fn finish_observation<T>(
    result: Poll<Result<T, Protocol>>,
    actor_failure: Option<runtime::Error>,
    cleanup: Option<Protocol>,
) -> Poll<Result<T, Error>> {
    if let Some(cause) = actor_failure {
        return Poll::Ready(Err(Error {
            cause: Cause::Actor(cause),
            cleanup: cleanup.map(Cause::Protocol),
        }));
    }
    // Native protocol failures can also trigger a failed physical close. Keep
    // that independent result even when no Actor error supplied a proxy cause.
    result.map(|r| {
        r.map_err(|cause| Error {
            cause: Cause::Protocol(cause),
            cleanup: cleanup.map(Cause::Protocol),
        })
    })
}
impl<const N: usize> native::NativeObserver for Observer<'_, '_, '_, '_, '_, '_, N> {
    fn links(
        &mut self,
        original: &gnunet_transport::Engine,
        selector: PeerId,
    ) -> Result<gnunet_transport::monitor::Links, Protocol> {
        if !self.bridge.active
            || self.bridge.closing
            || original.dv_current_source() != Some(&self.bridge.source)
            || !original.dv_source_accepting()
        {
            return Err(Protocol::StaleGeneration);
        }
        let routing = self.actor.routing().map_err(|error| {
            self.failure.get_or_insert(error);
            Protocol::Io
        })?;
        self.bridge.project_links(original, &routing, selector)
    }

    fn ready(
        &mut self,
        parent: &engine::TransferId,
        original: &gnunet_transport::Engine,
    ) -> Result<native::NativeAdmission, Protocol> {
        let Some(i) = self.bridge.sends.iter().position(|s| &s.native == parent) else {
            return Err(Protocol::Stale);
        };
        let r = &self.bridge.sends[i];
        if !r.actor_finished {
            match self.bridge.parent_retired(original, self.actor, r.actor) {
                Ok(true) => {
                    self.retire = Some(r.actor);
                    return Ok(native::NativeAdmission::Retiring);
                }
                Ok(false) => {}
                Err(e) => {
                    if let Cause::Actor(cause) = e.cause {
                        self.failure.get_or_insert(cause);
                    }
                    return Err(Protocol::Stale);
                }
            }
        }
        if !self.bridge.active || self.bridge.closing {
            return Err(Protocol::Deadline);
        }
        if Instant::now() >= r.budget.hard {
            if !r.actor_finished {
                self.retire = Some(r.actor);
                return Ok(native::NativeAdmission::Retiring);
            }
            return Err(Protocol::Deadline);
        }
        let ready = if r.actor_finished || r.written {
            self.actor.check_budget(r.budget)
        } else {
            self.actor.check_staged_output(r.actor)
        };
        if let Err(e) = ready {
            if matches!(&e, runtime::Error::TaskBudgetExpired) && !r.actor_finished {
                self.retire = Some(r.actor);
                return Ok(native::NativeAdmission::Retiring);
            }
            self.failure.get_or_insert(e);
            return Err(Protocol::Io);
        }
        Ok(native::NativeAdmission::Admit)
    }
    fn queued(&mut self, parent: &engine::TransferId) -> Result<(), Protocol> {
        let Some(i) = self.bridge.sends.iter().position(|s| &s.native == parent) else {
            return Err(Protocol::Stale);
        };
        if self.bridge.sends[i].queued || self.bridge.sends[i].actor_finished {
            return Ok(());
        }
        if let Err(e) = self.actor.queued(self.bridge.sends[i].actor) {
            self.failure.get_or_insert(e);
            return Err(Protocol::Io);
        }
        self.bridge.sends[i].queued = true;
        Ok(())
    }
    fn exposed(&mut self, parent: &engine::TransferId, bytes: usize) -> Result<(), Protocol> {
        if bytes == 0 {
            return Err(Protocol::InvalidInput);
        }
        let Some(i) = self.bridge.sends.iter().position(|s| &s.native == parent) else {
            return Err(Protocol::Stale);
        };
        if self.bridge.sends[i].exposed
            || self.bridge.sends[i].actor_finished
            || self.bridge.sends[i].written
        {
            return Ok(());
        }
        if !self.bridge.sends[i].queued {
            return Err(Protocol::Conflict);
        }
        if let Err(e) = self.actor.exposed(self.bridge.sends[i].actor) {
            self.failure.get_or_insert(e);
            return Err(Protocol::Io);
        }
        self.bridge.sends[i].exposed = true;
        Ok(())
    }
    fn cleanup(&mut self, error: Protocol) {
        self.cleanup.get_or_insert(error);
    }
}
#[cfg(test)]
mod observer_tests {
    use super::*;

    #[test]
    fn native_primary_retains_independent_physical_cleanup() {
        let actual =
            finish_observation::<()>(Poll::Ready(Err(Protocol::Stale)), None, Some(Protocol::Io));
        assert!(matches!(
            actual,
            Poll::Ready(Err(Error {
                cause: Cause::Protocol(Protocol::Stale),
                cleanup: Some(Cause::Protocol(Protocol::Io)),
            }))
        ));
    }

    #[test]
    fn actor_failure_keeps_precedence_over_native_proxy_error() {
        let actual = finish_observation::<()>(
            Poll::Ready(Err(Protocol::Io)),
            Some(runtime::Error::TaskBudgetExpired),
            Some(Protocol::Capacity),
        );
        assert!(matches!(
            actual,
            Poll::Ready(Err(Error {
                cause: Cause::Actor(runtime::Error::TaskBudgetExpired),
                cleanup: Some(Cause::Protocol(Protocol::Capacity)),
            }))
        ));
    }
}

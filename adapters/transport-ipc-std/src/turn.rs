use crate::{
    AddressStore, Server, Step,
    dv_bridge::{NativeObserver, NoObserver, Ports},
    maintenance,
};
use gnunet_transport::{Signer, Times};
use gnunet_types::{Entropy, Error};
use std::task::{Context, Poll};

/// Lending the original server and its ports for one selected native operation.
/// Listeners and maintenance cadence stay with the deployment owner.
pub struct NativeTurn<'a, S, E, A> {
    /// The original server, including any pending maintenance output.
    pub server: &'a mut Server,
    /// The caller's current monotonic and absolute sample.
    pub times: Times,
    /// The operation the caller selected for this turn.
    pub work: NativeWork<'a, S>,
    /// Entropy for this turn's protocol work.
    pub entropy: &'a mut E,
    /// Storage for this server's foreign address writes.
    pub store: &'a mut A,
}

/// A socket turn borrows the validation signer; maintenance does not use it.
pub enum NativeWork<'a, S> {
    /// Poll admitted client sockets and settle protocol work.
    Io(&'a mut S),
    /// Advance or resume the selected maintenance operation.
    Maintenance(maintenance::Work),
}

/// Progress on a lent turn. Only a server receipt settles its original work.
#[derive(Debug, Eq, PartialEq)]
pub enum TurnProgress {
    /// The observer performed cleanup; the selected operation must resume.
    Cleanup,
    /// The selected operation returned its server receipt.
    Settled(Step),
}

impl<S: Signer, E: Entropy, A: AddressStore> NativeTurn<'_, S, E, A> {
    /// Poll without an attached DV observer.
    pub fn poll(mut self, cx: &mut Context<'_>) -> Poll<Result<Step, Error>> {
        self.poll_observed(cx, &mut NoObserver)
    }

    /// Poll the same operation with the attached source's native observer.
    pub fn poll_observed(
        &mut self,
        cx: &mut Context<'_>,
        observer: &mut dyn NativeObserver,
    ) -> Poll<Result<Step, Error>> {
        match &mut self.work {
            NativeWork::Io(signer) => self.server.poll_step_observed_at(
                cx,
                None,
                self.times,
                Ports {
                    signer: &mut **signer,
                    entropy: self.entropy,
                    store: self.store,
                },
                observer,
            ),
            NativeWork::Maintenance(work) => self.server.poll_maintenance_observed_at(
                *work,
                self.times,
                self.entropy,
                self.store,
                observer,
            ),
        }
    }
}

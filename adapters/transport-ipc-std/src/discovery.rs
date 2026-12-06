//! Caller-driven address lookup. Stores supply candidates, never peer authority.
pub use gnunet_transport::application::DiscoveryCursor;
use gnunet_transport::{
    PeerId, Times,
    application::{AddressAdmission, Discovery},
};
use gnunet_types::Error;
use std::num::NonZeroUsize;

/// Whether this candidate was consumed or awaits actual output capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisitControl {
    /// Move past this candidate, including an unsupported communicator prefix.
    Continue,
    /// Retain this candidate's source position for a later original lookup.
    Pause,
}
/// Continuation after a bounded source enumeration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Visit {
    /// Source position that preserves the next unconsumed candidate.
    pub cursor: DiscoveryCursor,
    /// This source's current enumeration ended. Future retries begin a new scan.
    pub finished: bool,
}
/// Read-only candidate source. Its results are untrusted; communicator/peer
/// authentication is still required. An error may follow successful visits.
/// On a temporary refusal (`WouldBlock`, `Capacity`, or `NotReady`), the caller
/// reschedules the same demand from its original cursor. Other failures retain
/// the lease for the caller to supervise.
pub trait AddressSource {
    /// Visit only this peer, with explicit UTC expiry and a finite work quantum.
    /// Resume in the same source; position must survive expiry and replacement of
    /// earlier entries. Pause does not consume the candidate. Avoid blocking IO;
    /// asynchronous sources should expose their already-observed candidate state.
    fn visit(
        &mut self,
        peer: PeerId,
        utc: u64,
        start: DiscoveryCursor,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(&[u8]) -> Result<VisitControl, Error>,
    ) -> Result<Visit, Error>;
}
/// One bounded address-discovery step, independent of native delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryStep {
    /// No currently due application demand.
    Idle,
    /// Original application canceled or its physical MQ retired.
    Retired,
    /// A source pass completed; no address here is implicitly authenticated.
    Progress {
        /// New communicator create requests admitted.
        issued: usize,
        /// Source scan reached its current end.
        finished: bool,
    },
}
/// Owns the admitted lease until it settles or the caller supervises an error.
#[derive(Default)]
pub(crate) struct Pending(pub(crate) Option<Discovery>);
impl Pending {
    pub(crate) fn drive_at(
        &mut self,
        engine: &mut gnunet_transport::Engine,
        times: Times,
        source: &mut impl AddressSource,
        quantum: NonZeroUsize,
    ) -> Result<DiscoveryStep, Error> {
        engine.validate_times(times)?;
        if self.0.is_none() {
            self.0 = engine.discovery_at(times)?;
        }
        let Some(original) = &self.0 else {
            return Ok(DiscoveryStep::Idle);
        };
        if !engine.discovery_live(original) {
            self.0 = None;
            return Ok(DiscoveryStep::Retired);
        }
        let mut issued = 0;
        let visit = source.visit(
            original.peer(),
            times.absolute().as_micros(),
            original.cursor(),
            quantum,
            &mut |address| match engine.discovered_address_at(original, address, times) {
                Ok(AddressAdmission::Issued) => {
                    issued += 1;
                    Ok(VisitControl::Continue)
                }
                Ok(
                    AddressAdmission::Existing
                    | AddressAdmission::Unsupported
                    | AddressAdmission::Declined(_),
                ) => Ok(VisitControl::Continue),
                Ok(AddressAdmission::Deferred) => Ok(VisitControl::Pause),
                Err(Error::Malformed | Error::TooLarge) => Ok(VisitControl::Continue),
                Err(error) => Err(error),
            },
        );
        let visit = match visit {
            Ok(visit) => visit,
            Err(cause @ (Error::WouldBlock | Error::Capacity | Error::NotReady)) => {
                // The source did not return a new cursor. Yield to other due
                // peers and retry this demand without losing its place.
                engine.discovery_complete_at(original, times, Some(original.cursor()))?;
                self.0 = None;
                return Err(cause);
            }
            Err(cause) => return Err(cause),
        };
        engine.discovery_complete_at(original, times, (!visit.finished).then_some(visit.cursor))?;
        self.0 = None;
        Ok(DiscoveryStep::Progress {
            issued,
            finished: visit.finished,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_transport::{Engine, Limits, Signer};
    use gnunet_types::Entropy;
    use gnunet_wire::official::transport_application::{PREFERENCE_BYTES, Preference, Request};

    struct UnusedCrypto;

    impl Signer for UnusedCrypto {
        fn identity(&self) -> PeerId {
            PeerId([1; 32])
        }

        fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
            Err(Error::Authentication)
        }
    }

    impl Entropy for UnusedCrypto {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), Error> {
            Err(Error::Entropy)
        }
    }

    #[derive(Default)]
    struct Source {
        calls: Vec<(PeerId, DiscoveryCursor)>,
    }

    impl AddressSource for Source {
        fn visit(
            &mut self,
            peer: PeerId,
            _: u64,
            start: DiscoveryCursor,
            _: NonZeroUsize,
            _: &mut dyn FnMut(&[u8]) -> Result<VisitControl, Error>,
        ) -> Result<Visit, Error> {
            self.calls.push((peer, start));
            if peer == PeerId([2; 32]) {
                return Err(Error::Capacity);
            }
            Ok(Visit {
                cursor: start,
                finished: true,
            })
        }
    }

    #[test]
    fn refused_source_yields_without_losing_position() -> Result<(), Error> {
        let mut engine = Engine::new(UnusedCrypto.identity(), Limits::default())?;
        let app = engine.accept()?;
        let blocked = PeerId([2; 32]);
        let healthy = PeerId([3; 32]);
        let suggest = |engine: &mut Engine, peer: PeerId, now| -> Result<(), Error> {
            let mut frame = [0; PREFERENCE_BYTES];
            Request::Suggest(Preference {
                peer: peer.0,
                priority: 0,
                bandwidth: 0,
            })
            .encode(&mut frame)?;
            engine.receive(&app, &frame, now, &mut UnusedCrypto, &mut UnusedCrypto)?;
            Ok(())
        };
        suggest(&mut engine, blocked, 0)?;
        let original = engine.discovery(0)?.ok_or(Error::NotFound)?;
        let continuation = DiscoveryCursor::from_position(10, 3);
        engine.discovery_complete(&original, 0, Some(continuation))?;
        let now = Times::shared_coordinate(1_000_000);
        suggest(&mut engine, healthy, now.monotonic().0)?;

        let mut pending = Pending::default();
        let mut source = Source::default();
        assert_eq!(
            pending.drive_at(&mut engine, now, &mut source, NonZeroUsize::MIN),
            Err(Error::Capacity)
        );
        assert_eq!(
            pending.drive_at(&mut engine, now, &mut source, NonZeroUsize::MIN)?,
            DiscoveryStep::Progress {
                issued: 0,
                finished: true,
            }
        );
        let retry = Times::shared_coordinate(2_000_000);
        assert_eq!(
            pending.drive_at(&mut engine, retry, &mut source, NonZeroUsize::MIN),
            Err(Error::Capacity)
        );
        assert_eq!(
            source.calls,
            [
                (blocked, continuation),
                (healthy, DiscoveryCursor::START),
                (blocked, continuation),
            ]
        );
        Ok(())
    }
}

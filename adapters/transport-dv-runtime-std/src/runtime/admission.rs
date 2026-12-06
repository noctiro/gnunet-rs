//! Admit original DV input and preserve the failure scope of each stage.
use super::*;

struct Failure {
    error: Error,
    disposition: InputRefusalDisposition,
}
impl Failure {
    fn deferred(error: impl Into<Error>) -> Self {
        Self {
            error: error.into(),
            disposition: InputRefusalDisposition::Deferred,
        }
    }
    fn rejected(error: Protocol) -> Self {
        Self {
            error: error.into(),
            disposition: InputRefusalDisposition::Rejected,
        }
    }
    fn expired() -> Self {
        Self {
            error: Error::InputBudgetExpired,
            disposition: InputRefusalDisposition::Expired,
        }
    }
    fn source(error: impl Into<Error>) -> Self {
        Self {
            error: error.into(),
            disposition: InputRefusalDisposition::Source,
        }
    }
    fn with_origin<J>(self, origin: J) -> InputRefused<J> {
        InputRefused {
            origin,
            error: self.error,
            disposition: self.disposition,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Shape {
    Learn,
    Box,
}
/// The real complete official frame/source/recipient checks before any crypto
/// or provider work. A structural shape asserts no signature/AEAD authority.
fn inspect(bytes: &[u8], local: PeerId, neighbour: PeerId) -> Result<Shape, Failure> {
    let checked = (|| {
        let frame = Frame::decode(bytes)?;
        match frame.header().message_type().value() {
            dv::LEARN_TYPE => {
                dv::Learn::decode(bytes)?.check_source(local, neighbour)?;
                Ok(Shape::Learn)
            }
            dv::BOX_TYPE => {
                dv::BoxPacket::decode(bytes)?.check_recipient(local)?;
                Ok(Shape::Box)
            }
            _ => Err(Protocol::Unsupported),
        }
    })();
    checked.map_err(Failure::rejected)
}
fn check_bounds(bounds: &Bound, original: Option<Budget>, now: u64) -> Result<(), Failure> {
    bounds.check(now).map_err(|error| {
        if original.is_some_and(|original| {
            original.check_native().is_err() || now >= original.until.as_micros()
        }) {
            Failure::expired()
        } else {
            Failure::source(error)
        }
    })
}

impl<'id, 'source, 'pils, 'slots, 'out, J, const N: usize>
    Runtime<'id, 'source, 'pils, 'slots, 'out, J, N>
{
    /// Accept exactly one physical original DV frame within the actor byte budget.
    /// `origin` stays with this row until explicitly taken; no FC/CORE callback is
    /// sent here. Only actual direct queue identity is used for LEARN source checks.
    /// Refusal handling comes from its actual admission stage, never an error list.
    pub fn receive(
        &mut self,
        n: &Neighbour<'id>,
        origin: J,
        bytes: &[u8],
    ) -> Result<Token<'id>, InputRefused<J>> {
        self.receive_inner(n, origin, bytes.into(), None)
    }
    /// Actual bridge entry when original Engine/native admission predates this
    /// actor call. A fitting backing allocation moves only on acceptance. A
    /// refused input keeps its original bytes and both supplied time bounds.
    pub fn receive_with_budget(
        &mut self,
        n: &Neighbour<'id>,
        origin: J,
        frame: FrameInput<'_>,
        original: Budget,
    ) -> Result<Token<'id>, InputRefused<J>> {
        self.receive_inner(n, origin, frame, Some(original))
    }
    fn receive_inner(
        &mut self,
        n: &Neighbour<'id>,
        origin: J,
        frame: FrameInput<'_>,
        original: Option<Budget>,
    ) -> Result<Token<'id>, InputRefused<J>> {
        let admission: Result<_, Failure> = (|| {
            self.live().map_err(Failure::source)?;
            if let Some(original) = original {
                original.check_native().map_err(|_| Failure::expired())?;
            }
            if !self.has_neighbour(n) {
                return Err(Failure::rejected(Protocol::Stale));
            }
            let bytes = frame.bytes();
            if bytes.len() > self.limits.frame_bytes {
                return Err(Failure::rejected(Protocol::TooLarge));
            }
            let room = self.packet_bytes.room();
            if bytes.len() > room || self.inputs.is_full() {
                return Err(Failure::deferred(Protocol::Capacity));
            }
            let state = match inspect(bytes, self.source.local(), n.peer())? {
                Shape::Learn => InputState::Learn,
                Shape::Box => InputState::Box,
            };
            // A Clock can return the same numeric error as a remote decoder or
            // a capacity refusal. Its failure still belongs to this Actor source.
            let now = self.now().map_err(Failure::source)?;
            self.admission_identity(now).map_err(Failure::source)?;
            let mut bounds = self.bound(now).map_err(Failure::source)?;
            if let Some(original) = original {
                bounds.until = bounds.until.min(original.until.as_micros());
                bounds.hard = bounds.hard.min(original.hard);
            }
            check_bounds(&bounds, original, now)?;
            self.inputs.reserve().map_err(Failure::deferred)?;
            let token = self.instance.token().map_err(Failure::source)?;
            let bytes = self
                .packet_bytes
                .try_retain_input(frame)
                .map_err(Failure::deferred)?;
            Ok((state, bounds, bytes, token))
        })();
        match admission {
            Err(failure) => Err(failure.with_origin(origin)),
            Ok((state, bounds, bytes, token)) => {
                self.inputs.push(InputRow {
                    token,
                    neighbour: n.clone(),
                    origin: Some(origin),
                    bytes,
                    received: std::time::Instant::now(),
                    bounds,
                    state,
                    forwards: 0,
                    planning: true,
                    disposition: Disposition::Dropped,
                    debt: None,
                });
                self.inputs_changed();
                Ok(token)
            }
        }
    }
}

#[cfg(test)]
mod tests;

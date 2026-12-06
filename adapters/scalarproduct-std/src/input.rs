//! Authoritative original IPC role/total before any crypto/dependency source.
use crate::run::{Control, KeyLease, Registry};
use crate::{Error, Limits, Profile, Role};
use gnunet_scalarproduct::Value;
use gnunet_service_runtime::{
    clock::{Deadline, RuntimeClock},
    framing::{Framed, ReadStep},
};
use gnunet_types::{AbsoluteTime, Error as Fault};
use gnunet_wire::official::scalarproduct::{ClientRequest, ELEMENT_BYTES, Element};
use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    mem::size_of,
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::Poll,
};
use tokio::time::Instant;

/// Immutable original accepted intent and selected role/profile limits.
/// Captured before diagnostic/provider/allocator work, never when first polled.
pub(crate) struct Admission {
    pub id: u64,
    pub role: Role,
    pub limits: Limits,
    pub profile: Profile,
    pub started: Instant,
    pub now: u64,
}
#[derive(Clone, Copy)]
pub(crate) enum Participant<A> {
    Alice(A),
    Bob,
}

pub(crate) struct ComputationInput {
    session: [u8; 64],
    participant: Participant<[u8; 32]>,
    values: Vec<Value>,
    canonical_origin: u64,
}
impl ComputationInput {
    pub(crate) fn into_parts(self) -> ([u8; 64], Participant<[u8; 32]>, Vec<Value>, u64) {
        (
            self.session,
            self.participant,
            self.values,
            self.canonical_origin,
        )
    }
}

pub(crate) struct Prepared {
    pub computation: ComputationInput,
    pub lease: KeyLease,
    pub bounds: OperationBounds,
}

/// The original operation targets, carried unchanged from IPC admission.
/// The canonical never sentinel still leaves the independent native limit.
#[derive(Clone, Copy)]
pub(crate) struct OperationBounds {
    canonical: AbsoluteTime,
    native: Instant,
}

impl OperationBounds {
    pub(crate) const fn canonical(self) -> AbsoluteTime {
        self.canonical
    }

    pub(crate) const fn native(self) -> Instant {
        self.native
    }
}
struct Builder {
    session: [u8; 64],
    participant: Participant<[u8; 32]>,
    total: usize,
    values: Vec<Value>,
    lease: KeyLease,
}
impl Builder {
    fn new(
        id: u64,
        role: Role,
        request: ClientRequest<'_>,
        limits: Limits,
        profile: Profile,
        registry: Rc<RefCell<Registry>>,
    ) -> Result<Self, Error> {
        let (session, participant, total, elements) = match (role, request) {
            (
                Role::Alice,
                ClientRequest::Alice {
                    session,
                    peer,
                    total,
                    elements,
                    ..
                },
            ) => (*session, Participant::Alice(*peer), total, elements),
            (
                Role::Bob,
                ClientRequest::Bob {
                    session,
                    total,
                    elements,
                    ..
                },
            ) => (*session, Participant::Bob, total, elements),
            _ => return Err(Fault::Malformed.into()),
        };
        let total = usize::try_from(total).map_err(|_| Fault::TooLarge)?;
        if total == 0 || total > limits.max_rows {
            return Err(Fault::TooLarge.into());
        }
        let budget = profile.input_budget(limits)?;
        if total
            .checked_mul(size_of::<Value>())
            .ok_or(Fault::Overflow)?
            > budget
        {
            return Err(Fault::Capacity.into());
        }
        let lease = KeyLease::claim(registry, id, session)?;
        let mut values = Vec::new();
        values
            .try_reserve_exact(total)
            .map_err(|_| Fault::Capacity)?;
        if values
            .capacity()
            .checked_mul(size_of::<Value>())
            .ok_or(Fault::Overflow)?
            > budget
        {
            return Err(Fault::Capacity.into());
        }
        let mut this = Self {
            session,
            participant,
            total,
            values,
            lease,
        };
        this.append(elements)?;
        Ok(this)
    }
    fn append(&mut self, elements: &[[u8; ELEMENT_BYTES]]) -> Result<(), Error> {
        if elements.is_empty()
            || elements.len()
                > self
                    .total
                    .checked_sub(self.values.len())
                    .ok_or(Fault::Conflict)?
        {
            return Err(Fault::Malformed.into());
        }
        for bytes in elements {
            let item = Element::decode(bytes)?;
            self.values.push(Value::new(*item.key, item.value));
        }
        Ok(())
    }
    fn more(&mut self, request: ClientRequest<'_>) -> Result<(), Error> {
        match (self.participant, request) {
            (Participant::Alice(_), ClientRequest::AlicePart { elements })
            | (Participant::Bob, ClientRequest::BobPart { elements }) => self.append(elements),
            _ => Err(Fault::Malformed.into()),
        }
    }
    fn complete(&self) -> bool {
        self.values.len() == self.total
    }

    fn finish(self, canonical_origin: u64) -> Result<(ComputationInput, KeyLease), Error> {
        if !self.complete() {
            return Err(Fault::NotReady.into());
        }
        Ok((
            ComputationInput {
                session: self.session,
                participant: self.participant,
                values: self.values,
                canonical_origin,
            },
            self.lease,
        ))
    }
}

pub(crate) async fn read(
    admission: Admission,
    io: &mut Framed<u64>,
    clock: Arc<dyn RuntimeClock>,
    registry: Rc<RefCell<Registry>>,
    control: &Control,
) -> Result<Prepared, Error> {
    let Admission {
        id,
        role,
        limits,
        profile,
        started,
        now,
    } = admission;
    let native_until = started
        .checked_add(limits.operation)
        .ok_or(Fault::Overflow)?;
    let mut first = Some(
        started
            .checked_add(limits.first_input)
            .ok_or(Fault::Overflow)?,
    );
    let mut partial = None;
    let canonical_until = now
        .checked_add(u64::try_from(limits.operation.as_micros()).map_err(|_| Fault::Overflow)?)
        .map(AbsoluteTime::from_micros)
        .ok_or(Fault::Overflow)?;
    if Instant::now() >= native_until || first.is_some_and(|at| Instant::now() >= at) {
        return Err(Fault::Deadline.into());
    }
    let mut deadline = Deadline::at(clock.clone(), canonical_until)?;
    let mut timer = Box::pin(tokio::time::sleep_until(native_until));
    let mut builder: Option<Builder> = None;
    poll_fn(|cx| {
        if let Some(cause) = control.reason() {
            return Poll::Ready(Err(cause.into()));
        }
        let native = Instant::now();
        if native >= native_until
            || first.is_some_and(|at| native >= at)
            || partial.is_some_and(|at| native >= at)
        {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if clock.sample()?.now >= canonical_until {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if let Some(cause) = control.reason() {
            return Poll::Ready(Err(cause.into()));
        }
        if Instant::now() >= native_until
            || first.is_some_and(|at| Instant::now() >= at)
            || partial.is_some_and(|at| Instant::now() >= at)
        {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if let Poll::Ready(result) = Pin::new(&mut deadline).poll(cx) {
            result?;
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if let Some(cause) = control.reason() {
            return Poll::Ready(Err(cause.into()));
        }
        if Instant::now() >= native_until
            || first.is_some_and(|at| Instant::now() >= at)
            || partial.is_some_and(|at| Instant::now() >= at)
        {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        if let Some(bytes) = io.frame() {
            let request = ClientRequest::decode(bytes)?;
            if let Some(builder) = builder.as_mut() {
                builder.more(request)?;
            } else {
                builder = Some(Builder::new(
                    id,
                    role,
                    request,
                    limits,
                    profile,
                    registry.clone(),
                )?);
            }
            let _released = io.release_frame();
            first = None;
            partial = None;
            if let Some(ready) = builder.take_if(|builder| builder.complete()) {
                let (computation, lease) = ready.finish(now)?;
                return Poll::Ready(Ok(Prepared {
                    computation,
                    lease,
                    bounds: OperationBounds {
                        canonical: canonical_until,
                        native: native_until,
                    },
                }));
            }
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(cause) = control.reason() {
            return Poll::Ready(Err(cause.into()));
        }
        if Instant::now() >= native_until
            || first.is_some_and(|at| Instant::now() >= at)
            || partial.is_some_and(|at| Instant::now() >= at)
        {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        match io.poll_read(cx) {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(ReadStep::Eof)) => return Poll::Ready(Err(Fault::Closed.into())),
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                if bytes > 0 && !complete && partial.is_none() {
                    partial = Some(
                        native
                            .checked_add(limits.partial_input)
                            .ok_or(Fault::Overflow)?,
                    );
                }
                if complete {
                    partial = None;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Pending => {}
        }
        let at = Some(native_until)
            .into_iter()
            .chain(first)
            .chain(partial)
            .min()
            .ok_or(Fault::Conflict)?;
        timer.as_mut().reset(at);
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Fault::Deadline.into()));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{Action, Computation, Instance};
    use gnunet_types::Entropy;

    struct EntropyFixture;

    impl Entropy for EntropyFixture {
        fn fill(&mut self, destination: &mut [u8]) -> Result<(), Fault> {
            destination.fill(0);
            *destination.first_mut().ok_or(Fault::InvalidInput)? = 17;
            Ok(())
        }
    }

    #[test]
    fn multipart_alice_keeps_the_admitted_peer_and_rejects_bob_parts() -> Result<(), Error> {
        let registry = Rc::new(RefCell::new(Registry::new(1)?));
        let limits = Limits::default();
        let peer = [2; 32];
        let elements = [Element {
            key: &[3; 64],
            value: 1,
        }
        .encode()];
        let mut input = Builder::new(
            1,
            Role::Alice,
            ClientRequest::Alice {
                total: 2,
                reserved: 0,
                session: &[1; 64],
                peer: &peer,
                elements: &elements,
            },
            limits,
            Profile::Ecc,
            registry,
        )?;
        let tail = [Element {
            key: &[4; 64],
            value: 2,
        }
        .encode()];
        assert!(matches!(
            input.more(ClientRequest::BobPart { elements: &tail }),
            Err(Error::Protocol(Fault::Malformed))
        ));
        assert!(!input.complete());
        input.more(ClientRequest::AlicePart { elements: &tail })?;
        let (input, _lease) = input.finish(10)?;
        let brand = Instance::new();
        let computation = Computation::new(
            &brand,
            Profile::Ecc,
            input,
            limits,
            None,
            &mut EntropyFixture,
        )?;
        assert!(matches!(
            computation.effect().map(|effect| effect.action),
            Some(Action::ListenIntersection { peer: selected, .. }) if selected == peer
        ));
        Ok(())
    }
}

//! Receive storage for the configured foreground runtimes.
use crate::{
    Buffers, Fault, Instance, Limits, Profile, Runtime, Sources, bindings::BindPlan,
    credentials::Tls,
};
use gnunet_transport_quic::frame;
#[cfg(feature = "h3-profile")]
use gnunet_transport_quic::h3::{Slot, SlotLoan, SlotReservation};
use gnunet_types::Error;
use std::io;

pub(crate) struct FramePool {
    layout: Layout,
    limits: Limits,
    budget: usize,
}

enum Layout {
    Raw {
        body_bytes: usize,
    },
    #[cfg(feature = "h3-profile")]
    Http3(SlotReservation),
}

impl FramePool {
    pub(crate) fn new(profile: Profile, limits: Limits, budget: usize) -> Result<Self, Fault> {
        limits.validate()?;
        let connections = limits.backend.connections;
        let layout = match profile {
            Profile::Raw => {
                let body_bytes = connections
                    .checked_mul(limits.raw_body)
                    .ok_or(Error::Overflow)?;
                validate_budget::<frame::Slot<'_>>(budget, body_bytes, 0, connections)?;
                Layout::Raw { body_bytes }
            }
            #[cfg(feature = "h3-profile")]
            Profile::Http3 => {
                let reservation = SlotReservation::new(limits.h3_polls + 2, limits.h3_body)?;
                validate_h3_budget(budget, reservation, connections)?;
                Layout::Http3(reservation)
            }
            #[cfg(not(feature = "h3-profile"))]
            Profile::Http3 => return Err(Error::Unsupported.into()),
        };
        Ok(Self {
            layout,
            limits,
            budget,
        })
    }

    /// The same original loans stay alive through the caller's shutdown.
    pub(crate) async fn run<T, E: From<Fault>>(
        self,
        sources: Sources,
        bind: BindPlan,
        tls: Tls,
        socket_policy: gnunet_service_runtime::network::SocketPolicy,
        drive: impl AsyncFnOnce(&mut Runtime<'_, '_, '_, '_, '_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let instance = Instance::new();
        let mut pils = gnunet_pils::client::Instance::new();
        let profile = tls.profile();
        let endpoint = crate::runtime::EndpointSetup {
            bind,
            tls,
            socket_policy,
        };
        let connections = self.limits.backend.connections;
        match (self.layout, profile) {
            (Layout::Raw { body_bytes }, Profile::Raw) => {
                let mut loans = reserved(connections)?;
                validate_budget::<frame::Slot<'_>>(self.budget, body_bytes, 0, loans.capacity())?;
                loans.resize_with(connections, || Some(frame::Slot::lazy()));
                let mut runtime = Runtime::with_endpoint(
                    &instance,
                    &mut pils,
                    sources,
                    endpoint,
                    Buffers::Raw(&mut loans),
                    self.limits,
                )?;
                drive(&mut runtime).await
            }
            #[cfg(feature = "h3-profile")]
            (Layout::Http3(reservation), Profile::Http3) => {
                let mut loans = reserved(connections)?;
                validate_h3_budget(self.budget, reservation, loans.capacity())?;
                loans.resize_with(connections, || Some(SlotLoan::Deferred(reservation)));
                let mut runtime = Runtime::with_endpoint(
                    &instance,
                    &mut pils,
                    sources,
                    endpoint,
                    Buffers::Http3(&mut loans),
                    self.limits,
                )?;
                drive(&mut runtime).await
            }
            _ => Err(Fault::from(Error::Conflict).into()),
        }
    }
}

fn reserved<T>(capacity: usize) -> Result<Vec<T>, Fault> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    Ok(values)
}

#[cfg(feature = "h3-profile")]
fn validate_h3_budget(
    budget: usize,
    reservation: SlotReservation,
    loans: usize,
) -> Result<(), Fault> {
    let slots = reservation
        .capacity()
        .checked_mul(loans)
        .ok_or(Error::Overflow)?;
    let body_bytes = slots
        .checked_mul(reservation.body_capacity())
        .ok_or(Error::Overflow)?;
    let slot_bytes = slots
        .checked_mul(size_of::<Slot<'_, '_>>())
        .ok_or(Error::Overflow)?;
    validate_budget::<SlotLoan<'_, '_, '_>>(budget, body_bytes, slot_bytes, loans)
}

fn validate_budget<T>(
    budget: usize,
    body_bytes: usize,
    slot_bytes: usize,
    loans: usize,
) -> Result<(), Fault> {
    // Charge the full body allowance even when backing storage is deferred.
    let loan_bytes = loans
        .checked_mul(size_of::<Option<T>>())
        .ok_or(Error::Overflow)?;
    let total = body_bytes
        .checked_add(slot_bytes)
        .and_then(|bytes| bytes.checked_add(loan_bytes))
        .ok_or(Error::Overflow)?;
    if total > budget {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "QUIC receive pool exceeds FRAME_POOL_BYTES",
        )
        .into());
    }
    Ok(())
}

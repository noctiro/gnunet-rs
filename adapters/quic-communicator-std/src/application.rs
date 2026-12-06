//! Established links and the matching external loan pool for one endpoint.
use crate::{
    SendId,
    ipc::SendBody,
    raw,
    types::{Buffers, Fault, Limits},
};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_transport_quic::{Instance, Profile, Role, frame};
use gnunet_types::{Error as Protocol, MonoInstant};
use std::{marker::PhantomData, task::Context};
use tokio::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum FrameId<'id> {
    Raw(raw::FrameId<'id>),
    #[cfg(feature = "h3-profile")]
    Http3(crate::h3_link::FrameId<'id>),
}

pub(crate) struct Frame<'a, 'id> {
    pub(crate) id: FrameId<'id>,
    pub(crate) bytes: &'a [u8],
}

pub(crate) struct Options {
    pub(crate) local: [u8; 32],
    pub(crate) role: Role,
    pub(crate) until: MonoInstant,
    #[cfg(feature = "h3-profile")]
    pub(crate) hard: Instant,
    pub(crate) limits: Limits,
}

/// This handle stays with its connection row. It is never a driver,
/// flow-control, or external buffer slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkSlot(PackedSlot);

struct Established<T> {
    original: PackedSlot,
    link: T,
}

struct Store<'pool, T, Loan> {
    links: PackedSlots<Established<T>>,
    loans: &'pool mut [Option<Loan>],
}

impl<'pool, T, Loan> Store<'pool, T, Loan> {
    fn new(loans: &'pool mut [Option<Loan>]) -> Result<Self, Protocol> {
        Ok(Self {
            links: PackedSlots::new(loans.len())?,
            loans,
        })
    }

    fn adopt(
        &mut self,
        original: PackedSlot,
        build: impl FnOnce(&mut Option<Loan>) -> Result<T, Fault>,
    ) -> Result<LinkSlot, Fault> {
        let loan = self
            .loans
            .get_mut(original.offset())
            .ok_or(Protocol::Capacity)?;
        // The final placement is known before the constructor takes the loan.
        let slot = self.links.reserve_entry()?.try_insert_with(|_| {
            Ok::<_, Fault>(Established {
                original,
                link: build(loan)?,
            })
        })?;
        Ok(LinkSlot(slot))
    }

    fn get(&self, slot: LinkSlot) -> Option<&T> {
        self.links.get(slot.0).map(|row| &row.link)
    }

    fn get_mut(&mut self, slot: LinkSlot) -> Option<&mut T> {
        self.links.get_mut(slot.0).map(|row| &mut row.link)
    }

    fn recycle(
        &mut self,
        slot: LinkSlot,
        restore: impl FnOnce(T) -> Result<Loan, Fault>,
    ) -> Result<(), Fault> {
        let row = self.links.remove(slot.0).ok_or(Protocol::Stale)?;
        let loan = self
            .loans
            .get_mut(row.original.offset())
            .ok_or(Protocol::Stale)?;
        if loan.is_some() {
            return Err(Protocol::Conflict.into());
        }
        *loan = Some(restore(row.link)?);
        Ok(())
    }

    fn recycle_all(&mut self, restore: impl Fn(T) -> Result<Loan, Fault>) -> Result<(), Fault> {
        let mut result = Ok(());
        while let Some(slot) = self.links.last_slot() {
            result = result.and(self.recycle(LinkSlot(slot), &restore));
        }
        self.links.clear();
        result
    }

    fn available(&self) -> bool {
        self.links.is_empty() && self.loans.iter().all(Option::is_some)
    }
}

type RawStore<'id, 'pool, 'buf> = Store<'pool, raw::Link<'id, 'buf>, frame::Slot<'buf>>;
#[cfg(feature = "h3-profile")]
type Http3Store<'id, 'pool, 'slots, 'buf> = Store<
    'pool,
    crate::h3_link::Link<'id, 'slots, 'buf>,
    gnunet_transport_quic::h3::SlotLoan<'id, 'slots, 'buf>,
>;

enum Storage<'id, 'pool, 'slots, 'buf> {
    Raw(RawStore<'id, 'pool, 'buf>, PhantomData<&'slots mut ()>),
    #[cfg(feature = "h3-profile")]
    Http3(Http3Store<'id, 'pool, 'slots, 'buf>),
}

/// Only the selected profile allocates link rows, and only after a handshake.
pub(crate) struct Links<'id, 'pool, 'slots, 'buf>(Storage<'id, 'pool, 'slots, 'buf>);

impl<'id, 'pool, 'slots, 'buf> Links<'id, 'pool, 'slots, 'buf> {
    pub(crate) fn new(
        loans: Buffers<'pool, 'id, 'slots, 'buf>,
        profile: Profile,
        limits: Limits,
    ) -> Result<Self, Fault> {
        if loans.len() != limits.backend.connections {
            return Err(Protocol::InvalidInput.into());
        }
        let storage = match (loans, profile) {
            (Buffers::Raw(loans), Profile::Raw) => {
                if loans.iter().any(|loan| {
                    loan.as_ref()
                        .is_none_or(|slot| slot.validate(limits.raw_body).is_err())
                }) {
                    return Err(Protocol::InvalidInput.into());
                }
                Storage::Raw(Store::new(loans)?, PhantomData)
            }
            #[cfg(feature = "h3-profile")]
            (Buffers::Http3(loans), Profile::Http3) => {
                if limits.backend.bidi < (limits.h3_polls + 2) as u32
                    || loans.iter().any(|loan| {
                        loan.as_ref()
                            .is_none_or(|loan| loan.capacity() < limits.h3_polls + 2)
                    })
                {
                    return Err(Protocol::InvalidInput.into());
                }
                Storage::Http3(Store::new(loans)?)
            }
            #[cfg(not(feature = "h3-profile"))]
            (Buffers::Http3(_), Profile::Http3) => return Err(Protocol::Unsupported.into()),
            _ => return Err(Protocol::InvalidInput.into()),
        };
        Ok(Self(storage))
    }

    pub(crate) fn profile(&self) -> Profile {
        match &self.0 {
            Storage::Raw(..) => Profile::Raw,
            #[cfg(feature = "h3-profile")]
            Storage::Http3(_) => Profile::Http3,
        }
    }

    pub(crate) fn adopt(
        &mut self,
        original: PackedSlot,
        connection: &quinn::Connection,
        instance: &'id Instance,
        now: MonoInstant,
        options: Options,
    ) -> Result<LinkSlot, Fault> {
        let Options {
            local,
            role,
            until,
            #[cfg(feature = "h3-profile")]
            hard,
            limits,
        } = options;
        match &mut self.0 {
            Storage::Raw(store, _) => store.adopt(original, |loan| {
                raw::Link::adopt(
                    connection,
                    instance,
                    now,
                    loan,
                    gnunet_transport_quic::raw::Options {
                        local,
                        role,
                        until,
                        max_frame: limits.raw_body,
                    },
                )
                .map_err(Fault::from)
            }),
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => store.adopt(original, |loan| {
                crate::h3_link::Link::adopt(
                    connection,
                    instance,
                    now,
                    loan,
                    crate::h3_link::Options {
                        local,
                        profile: gnunet_transport_quic::h3::Options {
                            role,
                            until,
                            limits: gnunet_transport_quic::h3::Limits {
                                max_body: limits.h3_body,
                                header_bytes: limits.h3_headers,
                                polls: limits.h3_polls,
                            },
                        },
                        hard,
                        request_timeout: limits.h3_request_timeout,
                        max_requests: limits.h3_requests,
                    },
                )
                .map_err(Fault::Http3)
            }),
        }
    }

    pub(crate) fn get(&self, slot: LinkSlot) -> Option<&dyn Link<'id>> {
        match &self.0 {
            Storage::Raw(store, _) => Some(store.get(slot)?),
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => Some(store.get(slot)?),
        }
    }

    pub(crate) fn get_mut(&mut self, slot: LinkSlot) -> Option<&mut dyn Link<'id>> {
        match &mut self.0 {
            Storage::Raw(store, _) => Some(store.get_mut(slot)?),
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => Some(store.get_mut(slot)?),
        }
    }

    /// Only after the original driver has stopped and callback debts retire.
    pub(crate) fn recycle(&mut self, slot: LinkSlot) -> Result<(), Fault> {
        match &mut self.0 {
            Storage::Raw(store, _) => {
                store.recycle(slot, |link| Ok(link.recycle()?))?;
                store.links.reclaim_sparse_capacity();
            }
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => {
                store.recycle(slot, |link| link.recycle().map_err(Fault::Http3))?;
                store.links.reclaim_sparse_capacity();
            }
        }
        Ok(())
    }

    /// Return every remaining loan after the whole source has stopped.
    pub(crate) fn recycle_all(&mut self) -> Result<(), Fault> {
        match &mut self.0 {
            Storage::Raw(store, _) => store.recycle_all(|link| Ok(link.recycle()?)),
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => store.recycle_all(|link| link.recycle().map_err(Fault::Http3)),
        }
    }

    pub(crate) fn available(&self) -> bool {
        match &self.0 {
            Storage::Raw(store, _) => store.available(),
            #[cfg(feature = "h3-profile")]
            Storage::Http3(store) => store.available(),
        }
    }
}

/// Actual provider progress only; accepted plaintext is never a UDP-byte receipt.
pub(crate) enum Step {
    Pending,
    Activity {
        read: usize,
    },
    LinkReady,
    Claim([u8; 32]),
    Frame,
    IdentityAccepted(usize),
    ProviderAccepted {
        id: SendId,
        bytes: usize,
        complete: bool,
    },
    Fin,
}

/// Borrowed dispatch for an established link. The store owns concrete values.
pub(crate) trait Link<'id> {
    fn may_send(&self, now: MonoInstant) -> Result<bool, Fault>;
    fn send_capacity(&self, now: MonoInstant) -> Result<bool, Fault>;
    fn frame(&self, now: MonoInstant) -> Result<Option<Frame<'_, 'id>>, Fault>;
    fn release_frame(&mut self, id: FrameId<'id>) -> Result<usize, Fault>;
    fn queue(
        &mut self,
        id: SendId,
        bytes: SendBody,
        hard: Instant,
        now: MonoInstant,
    ) -> Result<(), Fault>;
    fn poll(&mut self, cx: &mut Context<'_>, now: MonoInstant) -> Result<Step, Fault>;
    fn take_accepted(&mut self, id: SendId) -> Result<(), Fault>;
    fn pending_send(&self) -> Option<(SendId, usize, usize)>;
    fn pending_send_unknown(&self) -> Option<SendId> {
        None
    }
    fn close(&mut self);
}

impl<'id> Link<'id> for raw::Link<'id, '_> {
    fn may_send(&self, now: MonoInstant) -> Result<bool, Fault> {
        Ok(Self::may_send(self, now)?)
    }

    fn send_capacity(&self, now: MonoInstant) -> Result<bool, Fault> {
        Ok(Self::may_send(self, now)? && Self::pending_send(self).is_none())
    }

    fn frame(&self, now: MonoInstant) -> Result<Option<Frame<'_, 'id>>, Fault> {
        Ok(Self::frame(self, now)?.map(|frame| Frame {
            id: FrameId::Raw(frame.id),
            bytes: frame.bytes,
        }))
    }

    fn release_frame(&mut self, id: FrameId<'id>) -> Result<usize, Fault> {
        match id {
            FrameId::Raw(id) => Ok(Self::release_frame(self, id)?),
            #[cfg(feature = "h3-profile")]
            FrameId::Http3(_) => Err(Protocol::Stale.into()),
        }
    }

    fn queue(
        &mut self,
        id: SendId,
        bytes: SendBody,
        hard: Instant,
        now: MonoInstant,
    ) -> Result<(), Fault> {
        Ok(Self::queue(self, id, bytes, hard, now)?)
    }

    fn poll(&mut self, cx: &mut Context<'_>, now: MonoInstant) -> Result<Step, Fault> {
        Ok(Self::poll(self, cx, now)?)
    }

    fn take_accepted(&mut self, id: SendId) -> Result<(), Fault> {
        Ok(Self::take_accepted(self, id)?)
    }

    fn pending_send(&self) -> Option<(SendId, usize, usize)> {
        Self::pending_send(self)
    }

    fn close(&mut self) {
        Self::close(self);
    }
}

#[cfg(feature = "h3-profile")]
impl<'id> Link<'id> for crate::h3_link::Link<'id, '_, '_> {
    fn may_send(&self, now: MonoInstant) -> Result<bool, Fault> {
        Self::may_send(self, now).map_err(Fault::Http3)
    }

    fn send_capacity(&self, now: MonoInstant) -> Result<bool, Fault> {
        Self::send_capacity(self, now).map_err(Fault::Http3)
    }

    fn frame(&self, now: MonoInstant) -> Result<Option<Frame<'_, 'id>>, Fault> {
        Ok(Self::frame(self, now)
            .map_err(Fault::Http3)?
            .map(|frame| Frame {
                id: FrameId::Http3(frame.id),
                bytes: frame.bytes,
            }))
    }

    fn release_frame(&mut self, id: FrameId<'id>) -> Result<usize, Fault> {
        match id {
            FrameId::Http3(id) => Self::release_frame(self, id).map_err(Fault::Http3),
            FrameId::Raw(_) => Err(Protocol::Stale.into()),
        }
    }

    fn queue(
        &mut self,
        id: SendId,
        bytes: SendBody,
        hard: Instant,
        now: MonoInstant,
    ) -> Result<(), Fault> {
        Self::queue(self, id, bytes, hard, now).map_err(Fault::Http3)
    }

    fn poll(&mut self, cx: &mut Context<'_>, now: MonoInstant) -> Result<Step, Fault> {
        Self::poll(self, cx, now).map_err(Fault::Http3)
    }

    fn take_accepted(&mut self, id: SendId) -> Result<(), Fault> {
        Self::take_accepted(self, id).map_err(Fault::Http3)
    }

    fn pending_send(&self) -> Option<(SendId, usize, usize)> {
        Self::pending_send(self)
    }

    fn pending_send_unknown(&self) -> Option<SendId> {
        Self::pending_send_unknown(self)
    }

    fn close(&mut self) {
        Self::close(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacted_links_recycle_to_their_original_rows() -> Result<(), Fault> {
        let mut loans = [Some(10), Some(20), Some(30)];
        let mut store = Store::new(&mut loans)?;
        let slot = |offset| PackedSlot::from_offset(offset).ok_or(Protocol::Capacity);
        let take = |loan: &mut Option<u8>| loan.take().ok_or_else(|| Protocol::Conflict.into());
        let first = store.adopt(slot(2)?, take)?;
        let second = store.adopt(slot(0)?, take)?;
        let third = store.adopt(slot(1)?, take)?;
        *store.get_mut(first).ok_or(Protocol::Stale)? += 1;
        store.recycle(first, Ok)?;
        assert_eq!(store.get(second), Some(&10));
        assert_eq!(store.get(third), Some(&20));

        // A replacement can borrow the returned loan even while other links
        // remain live and the former link's packed position has been reused.
        let replacement = store.adopt(slot(2)?, take)?;
        assert_eq!(store.get(replacement), Some(&31));
        store.recycle_all(Ok)?;
        assert!(store.available());
        assert_eq!(loans, [Some(10), Some(20), Some(31)]);
        Ok(())
    }
}

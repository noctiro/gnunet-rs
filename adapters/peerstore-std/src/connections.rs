//! Native slot ownership and wake routing for original connections.

use gnunet_peerstore::{Client, Loss, Output, OutputFrame, Service};
use gnunet_resources::{PackedSlot, PackedSlotSet, PackedSlots};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Class, Framed, Limits, ReceiveLayout, ReceiveStorage},
    readiness::ReadySlots,
};
use gnunet_types::Error;
use gnunet_wire::official::message_type;
use std::task::Waker;

const STORE_STORAGE: ReceiveStorage =
    ReceiveStorage::TransferSelected(&[ReceiveLayout::large(message_type::PEERSTORE_STORE, 0)]);

pub(super) struct Peer<'id> {
    pub(super) client: Client<'id>,
    pub(super) io: Framed<Output<'id>>,
    pub(super) turn: Turn,
}

#[derive(Clone, Copy)]
pub(super) enum Turn {
    Write,
    Read,
    Queue,
}

impl Turn {
    pub(super) const fn next(self) -> Self {
        match self {
            Self::Write => Self::Read,
            Self::Read => Self::Queue,
            Self::Queue => Self::Write,
        }
    }
}

impl<'id> Peer<'id> {
    pub(super) fn enqueue_reply(
        &mut self,
        core: &mut Service<'id, '_, '_>,
    ) -> Result<Option<Output<'id>>, Error> {
        if self.io.queued_frames() != 0 {
            return Ok(None);
        }
        let limit = core.record_capacity();
        let Some(prepared) = core.output_frame(self.client)? else {
            return Ok(None);
        };
        let output = prepared.output;
        match prepared.frame {
            OutputFrame::Contiguous(mut view) => {
                if let Some(frame) = view.try_share_within(limit)? {
                    self.io
                        .enqueue_frame(frame.into(), output, Class::Ordinary)
                        .map_err(|rejected| rejected.reason)?;
                } else {
                    self.io
                        .enqueue_copy(view.bytes(), output, Class::Ordinary)?;
                }
            }
            OutputFrame::Segmented { prefix, tail } => {
                self.io.send_queue().enqueue_shared_parts(
                    prefix,
                    tail.clone(),
                    output,
                    Class::Ordinary,
                )?;
            }
        }
        Ok(Some(output))
    }
}

pub(super) struct Peers<'id> {
    rows: PackedSlots<Peer<'id>>,
    ready: ReadySlots,
    waiting: PackedSlotSet,
    waiting_cursor: usize,
}

impl<'id> Peers<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
            waiting: PackedSlotSet::new(limit)?,
            waiting_cursor: 0,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    #[cfg(feature = "service")]
    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn last_slot(&self) -> Option<PackedSlot> {
        self.rows.last_slot()
    }

    pub(super) fn admit(
        &mut self,
        connection: Connection,
        core: &mut Service<'id, '_, '_>,
        io_slice_bytes: usize,
    ) -> Result<Client<'id>, Error> {
        let frame_bytes = core.record_capacity();
        let mut io = Framed::with_receive_storage(
            connection,
            Limits {
                frame_bytes,
                ordinary: Budget {
                    frames: 1,
                    bytes: frame_bytes,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes,
            },
            STORE_STORAGE,
        )?;
        let entry = self.rows.reserve_entry()?;
        let offset = entry.slot().offset();
        drop(self.ready.register(offset)?);
        let client = match core.attach_at(offset) {
            Ok(client) => client,
            Err(error) => {
                self.ready.remove(offset);
                io.retire();
                return Err(error);
            }
        };
        entry.insert(Peer {
            client,
            io,
            turn: Turn::Write,
        });
        Ok(client)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer<'id>> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Peer<'id>> {
        self.rows.get_mut(slot)
    }

    pub(super) fn find(&self, client: Client<'id>) -> Option<PackedSlot> {
        let slot = PackedSlot::from_offset(client.slot_offset())?;
        (self.rows.get(slot)?.client == client).then_some(slot)
    }

    pub(super) fn retire(
        &mut self,
        slot: PackedSlot,
        core: &mut Service<'id, '_, '_>,
    ) -> Result<Loss<'id>, Error> {
        let mut peer = self.rows.remove(slot).ok_or(Error::StaleGeneration)?;
        self.ready.remove(slot.offset());
        self.waiting.remove(slot);
        if self.rows.is_empty() {
            self.waiting.clear();
            self.waiting_cursor = 0;
        } else {
            self.rows.reclaim_sparse_capacity();
            self.waiting.reclaim(self.rows.extent());
        }
        peer.io.retire();
        core.detach(peer.client)
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        self.ready.schedule(slot.offset());
    }

    pub(super) fn schedule_client(&self, client: Client<'id>) {
        if let Some(slot) = self.find(client) {
            self.schedule(slot);
        }
    }

    #[cfg(feature = "service")]
    pub(super) fn schedule_all(&self) {
        self.ready.schedule_all();
    }

    pub(super) fn begin(&self, owner: &Waker) -> bool {
        self.ready.begin(owner)
    }

    pub(super) fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        let (offset, waker) = self.ready.pop_with_waker()?;
        Some((PackedSlot::from_offset(offset)?, waker))
    }

    pub(super) fn has_ready(&self) -> bool {
        self.ready.is_pending()
    }

    pub(super) fn park_for_storage(&mut self, slot: PackedSlot) -> Result<(), Error> {
        self.waiting.reserve(slot)?;
        self.waiting.insert_reserved(slot);
        Ok(())
    }

    pub(super) fn clear_storage_wait(&mut self, slot: PackedSlot) {
        self.waiting.remove(slot);
    }

    pub(super) fn has_storage_waiters(&self) -> bool {
        self.waiting.first().is_some()
    }

    pub(super) fn wake_storage_waiter(&mut self) {
        let next = self
            .waiting
            .first_from(self.waiting_cursor)
            .or_else(|| self.waiting.first());
        if let Some(slot) = next {
            self.waiting_cursor = slot.after();
            self.waiting.remove(slot);
            self.schedule(slot);
        }
    }
}

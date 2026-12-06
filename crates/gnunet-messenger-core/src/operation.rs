//! Operation quotas and atomic publication of a slot, its payload and event.

use crate::{
    Brand, Core, Error, Limits, Mode, Operation, OperationCell, OperationPhase, Room, Slot,
    room_tables::EpochCell,
    slots::bounded::{BoundedTable, SlotAdmission},
    state::{
        ByteStore, EpochRow, EventQueue, Job, OperationBinding, OperationClass, OperationRow,
        QueuedEvent, RetainedFrame, VacantEvent,
    },
};
#[cfg(feature = "alloc")]
use crate::{recipient::MemberRecipient, wire::envelope::Kind};
use gnunet_types::Error as Fault;

const CLIENT_PROTOCOL_CREDITS: usize = 2;
pub(crate) const MIN_CLIENT_OPERATIONS: usize = CLIENT_PROTOCOL_CREDITS + 1;

pub(crate) struct OperationDraft {
    binding: OperationBinding,
    job: Job,
    deadline: u64,
    #[cfg(feature = "alloc")]
    signed_kind: Option<Kind>,
    #[cfg(feature = "alloc")]
    pub group_keys: [Option<Slot>; 2],
    #[cfg(feature = "alloc")]
    recipient: Option<MemberRecipient>,
}

impl OperationDraft {
    pub fn new(binding: OperationBinding, job: Job, deadline: u64) -> Self {
        Self {
            binding,
            job,
            deadline,
            #[cfg(feature = "alloc")]
            signed_kind: None,
            #[cfg(feature = "alloc")]
            group_keys: [None; 2],
            #[cfg(feature = "alloc")]
            recipient: None,
        }
    }

    #[cfg(feature = "alloc")]
    pub fn with_signing(
        mut self,
        kind: Kind,
        group_keys: [Option<Slot>; 2],
        recipient: Option<MemberRecipient>,
    ) -> Self {
        self.signed_kind = Some(kind);
        self.group_keys = group_keys;
        self.recipient = recipient;
        self
    }
}

struct Admission<'core, 'id> {
    brand: Brand<'id>,
    room: Slot,
    class: OperationClass,
    slot: SlotAdmission<'core, 'id, OperationRow, OperationCell>,
    event: VacantEvent<'core>,
    work: &'core mut ByteStore<'id>,
    used: &'core mut usize,
    payload_budget: usize,
}

impl<'id> Admission<'_, 'id> {
    fn publish(self, draft: OperationDraft, charged_bytes: usize) -> Operation<'id> {
        // The slot and payload were both limited by the same retained budget.
        *self.used += self.slot.bytes() + charged_bytes;
        let operation = self.slot.insert(OperationRow {
            class: self.class,
            #[cfg(feature = "alloc")]
            join_echo: false,
            binding: draft.binding,
            #[cfg(feature = "alloc")]
            signed_kind: draft.signed_kind,
            #[cfg(feature = "alloc")]
            group_keys: draft.group_keys,
            #[cfg(feature = "alloc")]
            recipient: draft.recipient,
            job: draft.job,
            phase: OperationPhase::Prepared,
            deadline: draft.deadline,
            written: 0,
            charged_bytes,
        });
        self.event.insert(QueuedEvent::OperationChanged {
            room: self.room,
            operation,
            phase: OperationPhase::Prepared,
        });
        self.brand.operation_id(self.room, operation)
    }
}

type OperationTable<'id> = BoundedTable<'id, OperationRow, OperationCell>;
type EpochTable<'id> = BoundedTable<'id, EpochRow, EpochCell>;

fn class_capacity(operations: &OperationTable<'_>, mode: Mode, class: OperationClass) -> usize {
    let limit = operations.maximum();
    if !mode.is_client() {
        return limit.saturating_sub(operations.len());
    }
    let limit = match class {
        OperationClass::Ordinary => limit.saturating_sub(CLIENT_PROTOCOL_CREDITS),
        #[cfg(feature = "alloc")]
        OperationClass::Sync => 1,
        OperationClass::Dependency => 1,
    };
    limit.saturating_sub(
        operations
            .iter()
            .filter(|(_, op)| op.class == class)
            .count(),
    )
}

/// Resources bound to one room's operation table and event identity.
pub(crate) struct OperationPublisher<'core, 'id> {
    brand: Brand<'id>,
    room: Slot,
    pub(crate) room_key: &'core crate::Hash,
    mode: Mode,
    limits: &'core Limits,
    operations: &'core mut OperationTable<'id>,
    events: &'core mut EventQueue<'id>,
    work: &'core mut ByteStore<'id>,
    used: &'core mut usize,
}

impl<'core, 'id> OperationPublisher<'core, 'id> {
    pub(crate) const fn limits(&self) -> &Limits {
        self.limits
    }

    fn admit(
        self,
        class: OperationClass,
        payload_len: usize,
    ) -> Result<Admission<'core, 'id>, Error> {
        let budget = self.limits.total_bytes.saturating_sub(*self.used);
        if self.mode.is_client() && class_capacity(self.operations, self.mode, class) == 0 {
            return Err(Fault::WouldBlock.into());
        }
        let event = self.events.vacant()?;
        let slot = self
            .operations
            .prepare_admission(budget.checked_sub(payload_len).ok_or(Fault::Capacity)?)?;
        let payload_budget = budget.checked_sub(slot.bytes()).ok_or(Fault::Capacity)?;
        Ok(Admission {
            brand: self.brand,
            room: self.room,
            class,
            slot,
            event,
            work: self.work,
            used: self.used,
            payload_budget,
        })
    }

    pub(crate) fn write<T>(
        self,
        class: OperationClass,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<T, Error>,
        draft: impl FnOnce(RetainedFrame, &T) -> OperationDraft,
    ) -> Result<(Operation<'id>, T), Error> {
        let admission = self.admit(class, len)?;
        let (payload, result) = admission.work.write(len, admission.payload_budget, write)?;
        let charged = payload.capacity();
        let operation = admission.publish(draft(payload, &result), charged);
        Ok((operation, result))
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Remaining ordinary operation quota after client protocol credits.
    /// This does not reserve bytes, event space or an operation handle.
    pub fn ordinary_operation_capacity(&self, room: Room<'id>) -> Result<usize, Error> {
        let row = self.rooms.get(self.check_room(room)?)?;
        Ok(class_capacity(
            &row.operations,
            self.mode,
            OperationClass::Ordinary,
        ))
    }

    /// Bind the operation table and event identity together, leaving the same
    /// room's epoch keys available for read-only payload preparation.
    pub(crate) fn operation_room(
        &mut self,
        room: Slot,
    ) -> Result<(OperationPublisher<'_, 'id>, &EpochTable<'id>), Error> {
        let row = self.rooms.get_mut(room)?;
        Ok((
            OperationPublisher {
                brand: self.instance,
                room,
                room_key: &row.key,
                mode: self.mode,
                limits: &self.limits,
                operations: &mut row.operations,
                events: &mut self.events,
                work: &mut self.work,
                used: &mut self.used,
            },
            &row.epochs,
        ))
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn queue_provider_operation(
        &mut self,
        room: Slot,
        draft: OperationDraft,
    ) -> Result<Operation<'id>, Error> {
        debug_assert!(draft.job.payload().is_none());
        let (publisher, _) = self.operation_room(room)?;
        Ok(publisher
            .admit(OperationClass::Ordinary, 0)?
            .publish(draft, 0))
    }

    pub(crate) fn write_operation<T>(
        &mut self,
        room: Slot,
        class: OperationClass,
        len: usize,
        write: impl FnOnce(&mut [u8]) -> Result<T, Error>,
        draft: impl FnOnce(RetainedFrame, &T) -> OperationDraft,
    ) -> Result<(Operation<'id>, T), Error> {
        let (publisher, _) = self.operation_room(room)?;
        publisher.write(class, len, write, draft)
    }
}

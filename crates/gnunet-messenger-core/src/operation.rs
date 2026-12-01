//! Operation quotas and atomic publication of a slot, its payload and event.

use crate::{
    Brand, Core, Error, Mode, Operation, OperationCell, OperationPhase, Room, Slot,
    slots::bounded::SlotAdmission,
    state::{
        ByteStore, Job, OperationBinding, OperationClass, OperationRow, QueuedEvent, RetainedFrame,
        RoomRow, VacantEvent,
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

fn class_capacity(room: &RoomRow<'_>, mode: Mode, class: OperationClass) -> usize {
    let limit = room.operations.maximum();
    if !mode.is_client() {
        return limit.saturating_sub(room.operations.len());
    }
    let limit = match class {
        OperationClass::Ordinary => limit.saturating_sub(CLIENT_PROTOCOL_CREDITS),
        #[cfg(feature = "alloc")]
        OperationClass::Sync => 1,
        OperationClass::Dependency => 1,
    };
    limit.saturating_sub(
        room.operations
            .iter()
            .filter(|(_, op)| op.class == class)
            .count(),
    )
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Remaining ordinary operation quota after client protocol credits.
    /// This does not reserve bytes, event space or an operation handle.
    pub fn ordinary_operation_capacity(&self, room: Room<'id>) -> Result<usize, Error> {
        let row = self.rooms.get(self.check_room(room)?)?;
        Ok(class_capacity(row, self.mode, OperationClass::Ordinary))
    }

    fn admit_operation(
        &mut self,
        room: Slot,
        class: OperationClass,
        payload_len: usize,
    ) -> Result<Admission<'_, 'id>, Error> {
        let budget = self.remaining_bytes();
        let row = self.rooms.get_mut(room)?;
        if self.mode.is_client() && class_capacity(row, self.mode, class) == 0 {
            return Err(Fault::WouldBlock.into());
        }
        let event = self.events.vacant()?;
        let slot = row
            .operations
            .prepare_admission(budget.checked_sub(payload_len).ok_or(Fault::Capacity)?)?;
        let payload_budget = budget.checked_sub(slot.bytes()).ok_or(Fault::Capacity)?;
        Ok(Admission {
            brand: self.instance,
            room,
            class,
            slot,
            event,
            work: &mut self.work,
            used: &mut self.used,
            payload_budget,
        })
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn queue_provider_operation(
        &mut self,
        room: Slot,
        draft: OperationDraft,
    ) -> Result<Operation<'id>, Error> {
        debug_assert!(draft.job.payload().is_none());
        Ok(self
            .admit_operation(room, OperationClass::Ordinary, 0)?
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
        let admission = self.admit_operation(room, class, len)?;
        let (payload, result) = admission.work.write(len, admission.payload_budget, write)?;
        let charged = payload.capacity();
        let operation = admission.publish(draft(payload, &result), charged);
        Ok((operation, result))
    }
}

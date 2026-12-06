//! Admit replies for the original SET operations and retain only accepted elements.
use super::*;
use crate::{ElementOwned, Epoch, ResultValue, Status};
use core::ops::ControlFlow;
use gnunet_service_runtime::framing::{FrameInput, ReceiveLayout, ReceiveStorage};
use gnunet_wire::official::{
    message_type::{SET_ITER_ELEMENT, SET_RESULT},
    set::ClientResponse,
};

pub(super) const RECEIVE_STORAGE: ReceiveStorage = ReceiveStorage::TransferSelected(&[
    ReceiveLayout::large(SET_RESULT, 0),
    ReceiveLayout::large(SET_ITER_ELEMENT, 0),
]);

// The input path can commit local results while borrowing the receive cursor.
// An iteration stop must queue its acknowledgment after that borrow ends.
struct Input<'a> {
    limits: Limits,
    operation: OperationType,
    domain: &'a Owner,
    operations: &'a mut Vec<OperationReceipt>,
    iteration: &'a mut Option<Box<IterationReceipt>>,
    generation: &'a mut u32,
    copy: &'a mut Option<CopyReceipt>,
}

impl Set {
    pub(super) fn receive(&mut self) -> Result<SetProgress, Error> {
        let mut input = Input {
            limits: self.limits,
            operation: self.operation,
            domain: &self.domain,
            operations: &mut self.operations,
            iteration: &mut self.iteration,
            generation: &mut self.generation,
            copy: &mut self.copy,
        };
        match self
            .session
            .consume_frame(|epoch, frame| input.receive(epoch, frame))?
        {
            ControlFlow::Continue(progress) => Ok(progress),
            ControlFlow::Break(id) => {
                self.iteration_continue(&id, false)?;
                Ok(SetProgress::Activity)
            }
        }
    }
}

impl Input<'_> {
    fn receive(
        &mut self,
        epoch: Epoch,
        frame: FrameInput<'_>,
    ) -> Result<ControlFlow<IterationId, SetProgress>, Error> {
        let capacity = self.limits.frame_bytes;
        let progress = match ClientResponse::decode(frame.bytes(), self.limits.abi)? {
            ClientResponse::Result {
                current_size,
                request_id,
                status,
                element,
            } => {
                let Some(at) = self
                    .operations
                    .iter()
                    .position(|r| r.request_id == request_id && r.cancellation.is_none())
                else {
                    return Ok(ControlFlow::Continue(SetProgress::StaleResult {
                        request_id,
                    }));
                };
                let row = &self.operations[at];
                if !row.request_written {
                    return Err(Fault::Malformed.into());
                }
                let status = Status::from_raw(status)?;
                let (element_type, length) = (element.element_type, element.data.len());
                let value = ResultValue::from_reply(row.mode, status, || {
                    ElementOwned::retain_suffix(frame, element_type, length, capacity)
                })?;
                let row = &mut self.operations[at];
                row.current_size = Some(current_size);
                row.half_done |= status == Status::HalfDone;
                let operation = row.id.clone();
                let terminal = if status.terminal() {
                    Some(self.operations.remove(at))
                } else {
                    None
                };
                SetProgress::Result {
                    operation,
                    epoch,
                    current_size,
                    value,
                    terminal,
                }
            }
            ClientResponse::IterElement {
                iteration_id,
                element,
            } => {
                let row = self.iteration.as_mut().ok_or(Fault::Malformed)?;
                if row.generation != iteration_id
                    || !row.request_written
                    || row.awaiting_ack
                    || row.ack_pending.is_some()
                {
                    return Err(Fault::Malformed.into());
                }
                let id = row.id.clone();
                if row.cancellation.is_some() {
                    row.awaiting_ack = true;
                    return Ok(ControlFlow::Break(id));
                }
                let (element_type, length) = (element.element_type, element.data.len());
                let element = ElementOwned::retain_suffix(frame, element_type, length, capacity)?;
                row.elements = row.elements.checked_add(1).ok_or(Fault::Overflow)?;
                row.awaiting_ack = true;
                SetProgress::IterElement {
                    iteration: id,
                    element,
                }
            }
            ClientResponse::IterDone => {
                let Some(row) = self.iteration.as_ref() else {
                    return Ok(ControlFlow::Continue(SetProgress::Activity));
                };
                if !row.request_written || row.awaiting_ack || row.ack_pending.is_some() {
                    return Err(Fault::Malformed.into());
                }
                *self.generation = self.generation.checked_add(1).ok_or(Fault::Overflow)?;
                let receipt = self.iteration.take().ok_or(Fault::Stale)?;
                if receipt.cancellation.is_some() {
                    SetProgress::IterationCancelled(*receipt)
                } else {
                    SetProgress::IterDone(*receipt)
                }
            }
            ClientResponse::CopyLazy { cookie } => {
                if !self.copy.as_ref().is_some_and(|r| r.request_written) {
                    return Err(Fault::Malformed.into());
                }
                let request = self.copy.take().ok_or(Fault::Stale)?;
                let ticket = CopyTicket {
                    domain: self.domain.clone(),
                    epoch,
                    operation: self.operation,
                    cookie,
                };
                SetProgress::CopyReady { request, ticket }
            }
            ClientResponse::Request { .. } => return Err(Fault::Malformed.into()),
        };
        Ok(ControlFlow::Continue(progress))
    }
}

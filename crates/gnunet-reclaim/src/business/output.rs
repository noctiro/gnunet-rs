//! Prepared frames and their original application write receipts.

use super::{
    End, Job, Output,
    engine::Phase,
    memory::{Lease, Quota, encode_bytes},
};
use crate::ipc::Response;
use alloc::rc::Rc;
use core::mem;
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{FrameBuffer, OwnedFrame};

pub(super) struct PreparedResponse {
    frame: OwnedFrame,
    lease: Lease,
}

pub(super) struct PendingOutput {
    token: Output,
    final_item: bool,
    _lease: Lease,
    delivery: Delivery,
}

enum Delivery {
    Prepared(OwnedFrame),
    Queued { remaining: usize },
}

/// Borrow the exact original response while it is waiting for queue admission.
pub struct ResponseView<'a> {
    /// Exact original output identity.
    pub output: &'a Output,
    bytes: &'a [u8],
}

impl<'a> ResponseView<'a> {
    /// Borrow the original official wire bytes, including any private payload.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Decode the exact prepared official response.
    pub fn response(&self) -> Result<Response<'a>, Error> {
        Response::decode(self.bytes)
    }
}

impl PreparedResponse {
    pub(super) fn encode(quota: &Rc<Quota>, response: Response<'_>) -> Result<Self, Error> {
        let (bytes, lease) = encode_bytes(
            quota,
            response.encoded_len()?,
            mem::size_of::<Self>(),
            |out| response.encode(out),
        )?;
        Ok(Self {
            frame: OwnedFrame::from_zeroizing(bytes),
            lease,
        })
    }

    pub(super) fn pending(self, token: Output, final_item: bool) -> PendingOutput {
        PendingOutput {
            token,
            final_item,
            _lease: self.lease,
            delivery: Delivery::Prepared(self.frame),
        }
    }
}

impl Job {
    pub(super) fn encode_response(
        &self,
        response: Response<'_>,
    ) -> Result<PreparedResponse, Error> {
        PreparedResponse::encode(&self.quota, response)
    }

    pub(super) fn install_output(
        &mut self,
        response: PreparedResponse,
        final_item: bool,
    ) -> Result<(), Error> {
        if self.output.is_some() {
            return Err(Error::WouldBlock);
        }
        self.serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        self.output = Some(response.pending(
            Output {
                domain: self.domain.clone(),
                serial: self.serial,
            },
            final_item,
        ));
        Ok(())
    }

    /// Whether a response is waiting for queue admission. Use
    /// [status](Self::status) for debt that includes queued responses.
    #[must_use]
    pub fn has_prepared_output(&self) -> bool {
        self.output
            .as_ref()
            .is_some_and(|o| matches!(o.delivery, Delivery::Prepared(_)))
    }

    pub(super) fn discard_prepared_output(&mut self) {
        if self.has_prepared_output() {
            self.output = None;
        }
    }

    /// Inspect the exact original wire bytes before admission.
    #[must_use]
    pub fn response(&self) -> Option<ResponseView<'_>> {
        let output = self.output.as_ref()?;
        let Delivery::Prepared(frame) = &output.delivery else {
            return None;
        };
        Some(ResponseView {
            output: &output.token,
            bytes: frame.bytes(),
        })
    }

    /// Hand off the prepared frame to its actual application send queue.
    /// Success gives the native owner the original output token.
    /// Refusal must return the original frame unchanged. After admission the
    /// business lease stays charged until the whole write or queue retirement.
    ///
    /// # Errors
    ///
    /// Returns `Stale` when there is no output, `Replay` when it was already
    /// admitted, or the native owner's refusal. The callback runs only for a
    /// prepared frame and must report admission before attempting any writes.
    /// If it unwinds, retire the native queue before calling
    /// [`output_lost`](Self::output_lost).
    pub fn enqueue_output(
        &mut self,
        enqueue: impl FnOnce(OwnedFrame) -> Result<(), Rejected<OwnedFrame>>,
    ) -> Result<Output, Error> {
        let output = self.output.as_mut().ok_or(Error::Stale)?;
        let Delivery::Prepared(frame) = &mut output.delivery else {
            return Err(Error::Replay);
        };
        let remaining = frame.len();
        let frame = mem::replace(frame, FrameBuffer::default().freeze());
        // Keep the original lease if the callback unwinds while it owns the
        // frame. Only a returned original frame restores the prepared state.
        output.delivery = Delivery::Queued { remaining };
        match enqueue(frame) {
            Ok(()) => Ok(output.token.clone()),
            Err(Rejected { value, reason }) => {
                output.delivery = Delivery::Prepared(value);
                Err(reason)
            }
        }
    }

    /// Apply a positive write receipt from the original queue. Completing the
    /// whole write releases the lease. It neither proves remote consumption
    /// nor grants further iterator credit.
    ///
    /// # Errors
    /// Rejects stale tokens, zero or oversized writes, and completion flags
    /// inconsistent with the remaining length, without advancing the receipt.
    pub fn output_progress(
        &mut self,
        token: &Output,
        bytes: usize,
        complete: bool,
    ) -> Result<(), Error> {
        let output = self.output.as_mut().ok_or(Error::Stale)?;
        if output.token != *token || bytes == 0 {
            return Err(Error::Stale);
        }
        let Delivery::Queued { remaining } = &mut output.delivery else {
            return Err(Error::Stale);
        };
        let after = remaining.checked_sub(bytes).ok_or(Error::Overflow)?;
        if complete != (after == 0) {
            return Err(Error::Conflict);
        }
        if !complete {
            *remaining = after;
            return Ok(());
        }
        let final_item = output.final_item;
        self.output = None;
        if final_item {
            if self.end.is_none() {
                self.end = Some(End::Complete);
            }
        } else if self.end.is_none() && self.phase == Phase::Idle {
            self.iteration_output()?;
        }
        Ok(())
    }

    /// Retire output after physical loss of the original application queue.
    /// Independent provider operations still need their own retirement.
    pub fn output_lost(&mut self) {
        self.output = None;
        self.cancel();
    }
}

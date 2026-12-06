//! Apply native write progress to original operation receipts.
use super::*;
use crate::Epoch;

impl Set {
    pub(super) fn written(
        &mut self,
        epoch: Epoch,
        tag: Option<Tag>,
        bytes: usize,
        complete: bool,
        failure: Option<Error>,
    ) -> Result<SetProgress, Error> {
        let progress = self.write_progress(epoch, tag, bytes, complete)?;
        if let Some(error) = failure {
            // Preserve the actual write event once, but close this original MQ
            // before the caller can issue more work. Its loss remains available
            // to the next poll, native guard or explicit retirement.
            self.pending_loss = Some(self.failed(error, None));
        }
        Ok(progress)
    }
    fn write_progress(
        &mut self,
        epoch: Epoch,
        tag: Option<Tag>,
        bytes: usize,
        complete: bool,
    ) -> Result<SetProgress, Error> {
        let Some(tag) = tag else {
            if complete {
                self.copy_connect = None;
            }
            return Ok(SetProgress::InitializerWritten {
                epoch,
                bytes,
                complete,
            });
        };
        match tag {
            Tag::Mutation(serial) => {
                let at = self
                    .mutations
                    .iter()
                    .position(|r| r.id.serial == serial)
                    .ok_or(Fault::Stale)?;
                let r = &mut self.mutations[at];
                r.written = r.written.checked_add(bytes).ok_or(Fault::Overflow)?;
                r.whole = complete;
                if complete {
                    Ok(SetProgress::MutationWritten(self.mutations.remove(at)))
                } else {
                    Ok(SetProgress::Activity)
                }
            }
            Tag::Operation(rid) => {
                let row = self
                    .operations
                    .iter_mut()
                    .find(|r| r.request_id == rid)
                    .ok_or(Fault::Stale)?;
                row.written = row.written.checked_add(bytes).ok_or(Fault::Overflow)?;
                row.request_written = complete;
                if complete {
                    row.acceptance = None;
                }
                Ok(SetProgress::OperationWritten {
                    operation: row.id.clone(),
                    bytes,
                    complete,
                })
            }
            Tag::Cancel(rid) => {
                let at = self
                    .operations
                    .iter()
                    .position(|r| r.request_id == rid)
                    .ok_or(Fault::Stale)?;
                if complete {
                    let mut r = self.operations.remove(at);
                    r.cancellation_written = true;
                    Ok(SetProgress::OperationCancelled(r))
                } else {
                    Ok(SetProgress::Activity)
                }
            }
            Tag::Iterate(serial) => {
                let row = self
                    .iteration
                    .as_mut()
                    .filter(|r| r.id.serial == serial)
                    .ok_or(Fault::Stale)?;
                row.written = row.written.checked_add(bytes).ok_or(Fault::Overflow)?;
                row.request_written = complete;
                Ok(SetProgress::Activity)
            }
            Tag::IterAck(serial, more) => {
                let row = self
                    .iteration
                    .as_mut()
                    .filter(|r| r.id.serial == serial)
                    .ok_or(Fault::Stale)?;
                if row.ack_pending != Some(more) {
                    return Err(Fault::Stale.into());
                }
                if !complete {
                    return Ok(SetProgress::Activity);
                }
                row.ack_pending = None;
                if more {
                    Ok(SetProgress::Activity)
                } else {
                    row.stop_written = true;
                    self.generation = self.generation.checked_add(1).ok_or(Fault::Overflow)?;
                    Ok(SetProgress::IterationCancelled(
                        *self.iteration.take().ok_or(Fault::Stale)?,
                    ))
                }
            }
            Tag::Copy(serial) => {
                let row = self
                    .copy
                    .as_mut()
                    .filter(|r| r.id.serial == serial)
                    .ok_or(Fault::Stale)?;
                row.written = row.written.checked_add(bytes).ok_or(Fault::Overflow)?;
                row.request_written = complete;
                Ok(SetProgress::Activity)
            }
        }
    }
}

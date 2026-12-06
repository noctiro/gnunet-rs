//! One checked source and original request deadline through frame publication.
use super::{Client, operations::OperationDeadline, reply::Expected};
use crate::{Error, Operation, ipc};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error as Fault;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

pub(super) struct Admission<'client, 'id> {
    client: &'client mut Client<'id>,
    deadline: OperationDeadline,
    rid: u32,
}

impl<'id> Client<'id> {
    pub(super) fn admit(&mut self, until: u64) -> Result<Admission<'_, 'id>, Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if self.blocked || self.paused || self.admission_loss.is_some() {
            return Err(Fault::NotReady.into());
        }
        let now = self.admission_now()?;
        if until <= now || until == u64::MAX {
            return Err(Fault::Deadline.into());
        }
        let expires = until;
        let hard = Instant::now()
            .checked_add(Duration::from_micros(expires - now))
            .ok_or(Fault::Overflow)?;
        if self.operations.is_full() {
            return Err(Fault::Capacity.into());
        }
        let rid = self.rid()?;
        Ok(Admission {
            client: self,
            deadline: OperationDeadline { expires, hard },
            rid,
        })
    }

    pub(super) fn append(
        &mut self,
        request: ipc::Request<'_>,
        until: u64,
    ) -> Result<Operation<'id>, Error> {
        let label_bytes = self.limits.label_bytes;
        let admission = self.admit(until)?;
        let len = request.encoded_len()?;
        if request.request_id().is_some_and(|rid| rid != admission.rid) {
            return Err(Fault::Conflict.into());
        }
        let expected = Expected::from_request(request, label_bytes)?;
        admission.submit(len, expected, |_, output| request.encode(output))
    }
}

impl<'id> Admission<'_, 'id> {
    pub(super) fn frame_budget(&self) -> usize {
        self.client.available_frame_bytes()
    }

    pub(super) fn submit(
        self,
        len: usize,
        expected: Expected,
        encode: impl FnOnce(u32, &mut [u8]) -> Result<usize, Fault>,
    ) -> Result<Operation<'id>, Error> {
        let client = self.client;
        let total = client.bytes.checked_add(len).ok_or(Fault::Overflow)?;
        if len > client.limits.frame_bytes {
            return Err(Fault::TooLarge.into());
        }
        if total > client.limits.source_bytes {
            return Err(Fault::Capacity.into());
        }
        let mut encoded = Zeroizing::new(Vec::new());
        encoded
            .try_reserve_exact(len)
            .map_err(|_| Fault::Capacity)?;
        encoded.resize(len, 0);
        if encode(self.rid, &mut encoded)? != len {
            return Err(Fault::Conflict.into());
        }
        let operation = client.operations.insert(
            self.rid,
            expected,
            OwnedFrame::from_zeroizing(encoded),
            self.deadline,
        )?;
        client.bytes = total;
        client.next_rid = u64::from(self.rid) + 1;
        Ok(operation)
    }
}

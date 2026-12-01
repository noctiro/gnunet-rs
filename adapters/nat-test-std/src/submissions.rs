//! One bounded request per address, with compact receipts after the socket closes.

use super::{AddressId, Epoch, Failure, Progress, TargetEnd};
use gnunet_client_host::{
    EndpointSource,
    channel::{Channel, ConnectionStep},
};
use gnunet_resources::try_reserve_bounded;
use gnunet_service_runtime::framing::{Accounting, Budget, Class, Limits};
use gnunet_types::Error as Fault;
use gnunet_wire::official::nat::TestRequest;
use std::task::{Context, Poll};

type Packet = [u8; TestRequest::LEN];

enum SendState {
    Connecting(Packet),
    Writing,
}

struct Submission {
    index: usize,
    channel: Channel<()>,
    state: SendState,
}

enum Step {
    Activity,
    Wrote { bytes: usize, complete: bool },
}

impl Submission {
    fn new(index: usize, source: &EndpointSource, packet: Packet) -> Result<Self, Failure> {
        let channel = Channel::new(
            source.duplicate()?,
            Limits {
                frame_bytes: TestRequest::LEN,
                ordinary: Budget {
                    frames: 1,
                    bytes: TestRequest::LEN,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: TestRequest::LEN,
            },
        )?;
        Ok(Self {
            index,
            channel,
            state: SendState::Connecting(packet),
        })
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Step, Failure>> {
        match self.channel.poll_clock(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        if let SendState::Connecting(packet) = &self.state {
            match self.channel.poll_connect(cx)? {
                Poll::Pending => return Poll::Pending,
                // A failed connect has exposed no request bytes. Keep the same
                // CLIENT attempt sequence and its original deadline.
                Poll::Ready(ConnectionStep::Retry { .. }) => {
                    return Poll::Ready(Ok(Step::Activity));
                }
                Poll::Ready(ConnectionStep::Unavailable(error)) => {
                    return Poll::Ready(Err(error.into()));
                }
                Poll::Ready(ConnectionStep::Attached) => {}
            }
            self.channel
                .framing_mut()
                .ok_or(Fault::NotReady)?
                .enqueue_copy(packet, (), Class::Ordinary)?;
            self.state = SendState::Writing;
        }
        self.channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_write(cx)
            .map(|result| {
                result
                    .map(|write| Step::Wrote {
                        bytes: write.bytes,
                        complete: write.complete,
                    })
                    .map_err(Into::into)
            })
    }
}

pub(super) struct Targets<'id> {
    receipts: Vec<TargetEnd<'id>>,
    pending: Vec<Submission>,
    limit: usize,
    first: usize,
    cursor: usize,
}

impl<'id> Targets<'id> {
    pub(super) const LIMIT: usize = u16::MAX as usize;

    pub(super) const fn new(seed: u16, limit: usize) -> Self {
        Self {
            receipts: Vec::new(),
            pending: Vec::new(),
            limit,
            first: seed as usize % Self::LIMIT,
            cursor: 0,
        }
    }

    pub(super) fn add(
        &mut self,
        address: AddressId<'id>,
        epoch: Epoch<'id>,
        source: &EndpointSource,
        mut request: TestRequest,
    ) -> Result<Progress<'id>, Fault> {
        try_reserve_bounded(&mut self.receipts, self.limit, 1)?;
        let index = self.receipts.len();
        let target = index as u64 + 1;
        // Append-only indices cover the nonzero challenge space exactly once.
        // An address removal never frees its challenge for another target.
        let challenge = (self.first + index) % Self::LIMIT + 1;
        request.data = (challenge as u16).to_be_bytes();
        let mut packet = [0; TestRequest::LEN];
        request.encode(&mut packet)?;
        self.receipts.push(TargetEnd {
            target,
            address,
            epoch,
            bytes: 0,
            written: false,
            retired: false,
        });
        let result = try_reserve_bounded(&mut self.pending, self.limit, 1)
            .map_err(Failure::from)
            .and_then(|()| Submission::new(index, source, packet));
        Ok(match result {
            Ok(submission) => {
                self.pending.push(submission);
                Progress::Activity
            }
            Err(error) => Progress::TargetFailed { target, error },
        })
    }

    pub(super) fn matched(&self, challenge: [u8; 2]) -> Option<&TargetEnd<'id>> {
        let ordinal = usize::from(u16::from_be_bytes(challenge)).checked_sub(1)?;
        let index = (ordinal + Self::LIMIT - self.first) % Self::LIMIT;
        self.receipts
            .get(index)
            .filter(|target| target.written && !target.retired)
    }

    pub(super) fn retire(&mut self, address: AddressId<'id>, epoch: Epoch<'id>) {
        let Some(index) = self
            .receipts
            .iter()
            .rposition(|target| target.address == address && target.epoch == epoch)
        else {
            return;
        };
        self.receipts[index].retired = true;
        if let Some(slot) = self
            .pending
            .iter()
            .position(|submission| submission.index == index)
        {
            self.remove(slot);
        }
    }

    fn remove(&mut self, slot: usize) {
        drop(self.pending.swap_remove(slot));
        self.cursor %= self.pending.len().max(1);
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Progress<'id>> {
        let pending = self.pending.len();
        for offset in 0..pending {
            let slot = (self.cursor + offset) % pending;
            let submission = &mut self.pending[slot];
            let Poll::Ready(result) = submission.poll(cx) else {
                continue;
            };
            let receipt = &mut self.receipts[submission.index];
            self.cursor = (slot + 1) % pending;
            return Poll::Ready(match result {
                Ok(Step::Activity) => Progress::Activity,
                Ok(Step::Wrote { bytes, complete }) => {
                    receipt.bytes += bytes;
                    if complete {
                        receipt.written = true;
                        let progress = Progress::RequestWritten {
                            target: receipt.target,
                            address: receipt.address,
                        };
                        self.remove(slot);
                        progress
                    } else {
                        Progress::Activity
                    }
                }
                Err(error) => {
                    let target = receipt.target;
                    self.remove(slot);
                    Progress::TargetFailed { target, error }
                }
            });
        }
        Poll::Pending
    }

    pub(super) fn finish(&mut self) -> Vec<TargetEnd<'id>> {
        self.pending = Vec::new();
        std::mem::take(&mut self.receipts)
    }
}

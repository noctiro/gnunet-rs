//! Reserve the original local SEND result before committing native work.

use super::{SEND_RESULT_BYTES, sent};
use gnunet_service_runtime::framing::{FixedFrameSpare, Framed, OwnedFrame, WriteProgress};
use gnunet_types::Error;
use gnunet_udp_communicator_core::PeerId;
use gnunet_wire::official::FrameBuffer;
use std::{
    io,
    task::{Context, Poll},
};

/// One erased spare outside the live effect budget on the attached MQ.
#[derive(Default)]
pub(crate) struct SendResults(Option<FixedFrameSpare>);

impl SendResults {
    pub(crate) fn reserve(
        &mut self,
        qid: u32,
        mid: [u8; 8],
        peer: PeerId,
    ) -> Result<SendResult, Error> {
        let spare = match &mut self.0 {
            Some(spare) => spare,
            empty @ None => empty.insert(FixedFrameSpare::new(SEND_RESULT_BYTES)?),
        };
        Ok(SendResult {
            qid,
            mid,
            peer,
            bytes: spare.prepare()?,
        })
    }

    pub(crate) fn poll_write<Origin: Copy>(
        &mut self,
        io: &mut Framed<Origin>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        match self.0.as_mut() {
            Some(spare) => io.poll_write_reusing(cx, spare),
            None => io.poll_write(cx),
        }
    }

    pub(crate) fn retire<Origin: Copy>(&mut self, io: &mut Framed<Origin>) {
        io.retire();
        self.0 = None;
    }
}

pub(crate) struct SendResult {
    pub(crate) qid: u32,
    pub(crate) mid: [u8; 8],
    pub(crate) peer: PeerId,
    bytes: FrameBuffer,
}

impl SendResult {
    pub(crate) fn finish(mut self, success: bool) -> Result<OwnedFrame, Error> {
        sent(
            self.qid,
            self.mid,
            self.peer,
            success,
            self.bytes.bytes_mut(),
        )?;
        Ok(self.bytes.freeze())
    }
}

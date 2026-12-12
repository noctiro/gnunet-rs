//! Compact TRANSPORT effect buffers owned by one attached MQ.

use super::{ACK_NOTIFY_BYTES, INCOMING_PREFIX, SEND_RESULT_BYTES, sent};
use gnunet_service_runtime::framing::{FixedFrameSpare, Framed, OwnedFrame, WriteProgress};
use gnunet_types::Error;
use gnunet_udp_communicator_core::{PeerId, send::DatagramLayout};
use gnunet_wire::official::FrameBuffer;
use std::{
    io,
    task::{Context, Poll},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct EffectBuffers {
    result: Option<FixedFrameSpare>,
    notification: Option<FixedFrameSpare>,
    incoming: Option<FixedFrameSpare>,
}

impl EffectBuffers {
    pub(crate) fn reserve_result(
        &mut self,
        qid: u32,
        mid: [u8; 8],
        peer: PeerId,
    ) -> Result<SendResult, Error> {
        Ok(SendResult {
            qid,
            mid,
            peer,
            bytes: FixedFrameSpare::select(&mut self.result, SEND_RESULT_BYTES)?.prepare()?,
        })
    }

    pub(super) fn notification(&mut self) -> Result<FrameBuffer, Error> {
        FixedFrameSpare::select(&mut self.notification, ACK_NOTIFY_BYTES)?.prepare()
    }

    pub(super) fn incoming(&mut self, size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        const MAX_CACHED: usize = INCOMING_PREFIX + DatagramLayout::IPV4.boxed_mtu();
        if size > MAX_CACHED {
            return FixedFrameSpare::new(size)?.prepare_append();
        }
        FixedFrameSpare::select(&mut self.incoming, size)?.prepare_append()
    }

    pub(crate) fn poll_write<Origin: Copy>(
        &mut self,
        io: &mut Framed<Origin>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        let spares = [&mut self.result, &mut self.notification, &mut self.incoming];
        io.poll_write_with_spares(cx, spares.into_iter().flatten())
    }

    pub(crate) fn retire<Origin: Copy>(&mut self, io: &mut Framed<Origin>) {
        io.retire();
        *self = Self::default();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ordinary_frames_select_the_cached_incoming_size() -> Result<(), Error> {
        let mut buffers = EffectBuffers::default();
        for size in [128, 1024, 1024, 256] {
            let bytes = buffers.incoming(size)?;
            assert!(bytes.is_empty());
            assert_eq!(bytes.capacity(), size);
            assert_eq!(
                buffers.incoming.as_ref().map(FixedFrameSpare::frame_bytes),
                Some(size)
            );
        }
        let temporary = buffers.incoming(4096)?;
        assert_eq!(temporary.capacity(), 4096);
        assert_eq!(
            buffers.incoming.as_ref().map(FixedFrameSpare::frame_bytes),
            Some(256)
        );
        Ok(())
    }
}

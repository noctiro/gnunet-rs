//! Incremental receive framing for one original helper stdout stream.

use super::{HEADER, PACKET_PREFIX, VPN_HELPER};
use crate::receive::ReceiveSlot;
use crate::{Epoch, LossCause, Mode, PacketError, Received};
use gnunet_wire::official::MessageHeader;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    time::Instant,
};

#[derive(Debug)]
pub(super) enum Event {
    Packet(Received),
    Rejected(PacketError),
    Lost(LossCause),
}

#[derive(Clone, Copy)]
struct Partial {
    used: usize,
    needed: usize,
    until: Instant,
}

pub(super) struct Input {
    slot: ReceiveSlot,
    partial: Option<Partial>,
    read_bytes: u64,
}

impl Input {
    pub(super) fn new(capacity: usize) -> io::Result<Self> {
        Ok(Self {
            slot: ReceiveSlot::new(capacity)?,
            partial: None,
            read_bytes: 0,
        })
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.partial.map(|partial| partial.until)
    }

    pub(super) fn read_bytes(&self) -> u64 {
        self.read_bytes
    }

    pub(super) fn retire(&mut self) -> usize {
        let partial_bytes = self.partial.take().map_or(0, |partial| partial.used);
        self.slot.retire();
        partial_bytes
    }

    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut (impl AsyncRead + Unpin),
        epoch: &Epoch,
        partial_lifetime: Duration,
    ) -> Poll<Event> {
        let mut buffer = ready!(self.slot.poll_buffer(cx));
        let (used, needed) = self.partial.map_or((0, HEADER), |p| (p.used, p.needed));
        let mut read = ReadBuf::new(&mut buffer.bytes_mut()[used..needed]);
        match ready!(Pin::new(io).poll_read(cx, &mut read)) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Err(error) => return Poll::Ready(Event::Lost(LossCause::Io(error))),
            Ok(()) => {}
        }
        let received = read.filled().len();
        if received == 0 {
            return Poll::Ready(Event::Lost(LossCause::Eof));
        }
        self.read_bytes = self.read_bytes.saturating_add(received as u64);
        let used = used + received;
        let until = match self.deadline() {
            Some(until) => until,
            None => match Instant::now().checked_add(partial_lifetime) {
                Some(until) => until,
                None => return Poll::Ready(Event::Lost(LossCause::Capacity)),
            },
        };
        let needed = if used == HEADER && needed == HEADER {
            let Some(header) = MessageHeader::decode(&buffer.bytes()[..HEADER])
                .ok()
                .filter(|header| {
                    header.message_type() == VPN_HELPER
                        && (PACKET_PREFIX + 20..=buffer.bytes().len()).contains(&header.size())
                })
            else {
                self.partial = Some(Partial {
                    used,
                    needed,
                    until,
                });
                return Poll::Ready(Event::Lost(LossCause::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "official VPN helper frame header",
                ))));
            };
            header.size()
        } else {
            needed
        };
        if used != needed {
            self.partial = Some(Partial {
                used,
                needed,
                until,
            });
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.partial = None;
        buffer.clear_on_return(used);
        Poll::Ready(match buffer.packet(epoch, Mode::LinuxPi, HEADER..used) {
            Ok(packet) => Event::Packet(packet),
            Err(error) => Event::Rejected(error),
        })
    }
}

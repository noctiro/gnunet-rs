//! Bounded callback ingress with storage recycled from the coordinator.

use super::{ReadBuffer, ReadPacket};
use std::{collections::VecDeque, io, mem};

pub(super) struct Queue {
    packets: VecDeque<Vec<u8>>,
    spare: Vec<u8>,
    limit: usize,
}

impl Queue {
    pub(super) fn new(limit: usize) -> io::Result<Self> {
        let mut packets = VecDeque::new();
        packets.try_reserve_exact(limit).map_err(io::Error::other)?;
        Ok(Self {
            packets,
            spare: Vec::new(),
            limit,
        })
    }

    pub(super) fn enqueue(&mut self, packet: &[u8]) -> io::Result<()> {
        if self.packets.len() == self.limit {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.spare
            .try_reserve_exact(packet.len())
            .map_err(io::Error::other)?;
        self.spare.extend_from_slice(packet);
        self.packets.push_back(mem::take(&mut self.spare));
        Ok(())
    }

    pub(super) fn deliver<'packet>(
        &mut self,
        buffer: ReadBuffer<'packet>,
    ) -> Option<io::Result<ReadPacket<'packet>>> {
        let mut packet = self.packets.pop_front()?;
        let maximum = buffer.maximum();
        let result = buffer.transfer(&mut packet);
        let capacity = packet.capacity();
        if capacity <= maximum && capacity > self.spare.capacity() {
            packet.clear();
            self.spare = packet;
        }
        Some(result)
    }

    pub(super) fn clear(&mut self) {
        self.packets.clear();
        self.spare = Vec::new();
    }
}

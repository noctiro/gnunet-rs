//! Actual TUN packets→original VPN channel replies and embedded-quote NAT lookup.
use super::*;
impl Engine<'_> {
    fn lookup(&self, tuple: Tuple) -> Result<PackedSlot, Error> {
        self.flows
            .lookup_tuple(tuple)
            .filter(|&slot| {
                self.flows
                    .get(slot)
                    .is_some_and(|r| !r.closing && !r.peer_closed)
            })
            .ok_or(Error::NotFound)
    }
    /// Process one actual complete normalized raw IP packet read from this exact
    /// original TUN. Checksums and full tuple select the original real flow.
    /// WouldBlock preserves caller input; no result/delivery is fabricated.
    pub fn from_tun(&mut self, tun: &Tun, bytes: &[u8], now: MonoInstant) -> Result<Flow, Error> {
        self.valid_tun(tun)?;
        let now = self.time(now)?;
        if bytes.len() > self.limits.packet_bytes {
            return Err(Error::TooLarge);
        }
        let returned = Returned::parse(bytes)?;
        let index = self.lookup(returned.tuple())?;
        let r = self.record(index)?;
        self.check_flow_source(r)?;
        let flow = r.handle(index, &self.stamp);
        let profile = r.af.reply();
        let message = returned.message(profile);
        let idle = now.checked_add(self.limits.idle).ok_or(Error::Overflow)?;
        self.queue_peer(&flow, profile, message)?;
        self.edit_record(index, |r| {
            r.last = now;
            r.idle = idle;
            if let PeerMessage::Tcp { header, .. } = message {
                let flags = header[13];
                let ack = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
                r.tcp.established |= r.tcp.syn && flags & 0x12 == 0x12 && r.syn_end == Some(ack);
                r.tcp.remote_fin |= flags & 1 != 0;
                r.tcp.reset |= flags & 4 != 0;
            }
        })?;
        Ok(flow)
    }
}

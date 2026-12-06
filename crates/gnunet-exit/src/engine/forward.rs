//! Actual VPN skeleton→IP forwarding. Endpoint TCP state remains at endpoints.
use super::*;
use gnunet_wire::official::vpn::icmp::icmp_error;
impl Engine<'_> {
    fn pool(&self, family: Family) -> Result<Pool, Error> {
        match family {
            Family::V4 => self.config.ipv4,
            Family::V6 => self.config.ipv6,
        }
        .ok_or(Error::Unavailable)
    }
    fn tuple(
        &self,
        index: PackedSlot,
        remote: Endpoint,
        protocol: Protocol,
        requested: u16,
        entropy: &mut impl Entropy,
    ) -> Result<Tuple, Error> {
        let record = self.record(index)?;
        if let Some(tuple) = record.tuple() {
            if tuple.remote != remote
                || tuple.protocol != protocol
                || (requested != 0 && requested != tuple.local.port)
            {
                return Err(Error::Conflict);
            }
            return Ok(tuple);
        }
        if let Route::Internet(family) = record.route
            && (family != remote.address.family() || !self.config.policy.allows(remote, protocol))
        {
            return Err(Error::PermissionDenied);
        }
        let pool = self.pool(remote.address.family())?;
        for _ in 0..self.limits.entropy_draws {
            let local = pool.candidate(protocol, requested, entropy, self.limits.entropy_draws)?;
            let tuple = Tuple {
                remote,
                local,
                protocol,
            };
            tuple.validate()?;
            if self.flows.lookup_tuple(tuple).is_none() {
                return Ok(tuple);
            }
        }
        Err(Error::Capacity)
    }
    fn select_tuple(
        &self,
        index: PackedSlot,
        message: PeerMessage<'_>,
        profile: AfProfile,
        entropy: &mut impl Entropy,
    ) -> Result<Tuple, Error> {
        let r = self.record(index)?;
        let route = r.route;
        let assigned = r.tuple();
        match message {
            PeerMessage::TcpInternet {
                destination,
                header,
                ..
            } => {
                if !matches!(route, Route::Internet(_)) || assigned.is_some() {
                    return Err(Error::Conflict);
                }
                let remote = Endpoint {
                    address: destination,
                    port: u16::from_be_bytes([header[2], header[3]]),
                };
                self.tuple(index, remote, Protocol::Tcp, 0, entropy)
            }
            PeerMessage::TcpService { .. } => {
                let service = self.services.select(route, Some(Protocol::Tcp))?;
                if assigned.is_some() {
                    return Err(Error::Conflict);
                }
                self.tuple(index, service.target, Protocol::Tcp, 0, entropy)
            }
            PeerMessage::Tcp { to_exit: true, .. } => assigned.ok_or(Error::NotReady),
            PeerMessage::UdpInternet {
                address,
                source,
                destination,
                ..
            } => {
                if !matches!(route, Route::Internet(_)) {
                    return Err(Error::PermissionDenied);
                }
                self.tuple(
                    index,
                    Endpoint {
                        address,
                        port: destination,
                    },
                    Protocol::Udp,
                    source,
                    entropy,
                )
            }
            PeerMessage::UdpService { source, .. } => {
                let service = self.services.select(route, Some(Protocol::Udp))?;
                self.tuple(index, service.target, Protocol::Udp, source, entropy)
            }
            PeerMessage::IcmpInternet { destination, .. } => {
                if !matches!(route, Route::Internet(_)) {
                    return Err(Error::PermissionDenied);
                }
                let protocol = assigned.map_or(
                    if destination.family() == Family::V4 {
                        Protocol::Icmp
                    } else {
                        Protocol::Icmp6
                    },
                    |t| t.protocol,
                );
                let remote = assigned.map_or(
                    Endpoint {
                        address: destination,
                        port: 0,
                    },
                    |t| t.remote,
                );
                if remote.address != destination {
                    return Err(Error::Conflict);
                }
                self.tuple(index, remote, protocol, 0, entropy)
            }
            PeerMessage::IcmpService { af, header, .. } => {
                // Existing TCP/UDP tuples select their original endpoint.
                // A first standalone ICMP request can select only a unique
                // configured target; never use whichever shared hash came first.
                let transport = assigned
                    .filter(|tuple| !tuple.protocol.is_icmp())
                    .map(|tuple| tuple.protocol);
                let service = self.services.select(route, transport)?;
                let from = profile.family(af)?;
                let protocol = assigned.map_or(
                    if icmp_error(from, header[0]) {
                        service.protocol
                    } else if service.target.address.family() == Family::V4 {
                        Protocol::Icmp
                    } else {
                        Protocol::Icmp6
                    },
                    |t| t.protocol,
                );
                let mut remote = service.target;
                if protocol.is_icmp() {
                    remote.port = 0
                }
                self.tuple(index, remote, protocol, 0, entropy)
            }
            _ => Err(Error::Unsupported),
        }
    }
    /// Admit an original VPN application frame without an outer batch.
    /// `WouldBlock` retains the input at its caller without committing the frame.
    pub fn receive(
        &mut self,
        flow: &Flow,
        bytes: &[u8],
        now: MonoInstant,
        entropy: &mut impl Entropy,
    ) -> Result<Input, Error> {
        self.receive_for(flow, None, bytes, now, entropy)
    }

    /// Admit the next original inner frame of this batch using its fixed deadline.
    /// The host retains the outer CADET delivery until its native ACK can queue.
    ///
    /// # Errors
    /// Refuses stale or expired batches and unexpected inner frames. Returns
    /// `WouldBlock` while an earlier inner frame or native capacity is occupied.
    pub fn receive_batched(
        &mut self,
        batch: &InputBatch,
        bytes: &[u8],
        now: MonoInstant,
        entropy: &mut impl Entropy,
    ) -> Result<Input, Error> {
        self.receive_for(&batch.flow, Some(batch.serial), bytes, now, entropy)
    }

    fn receive_for(
        &mut self,
        flow: &Flow,
        batch: Option<NonZeroU64>,
        bytes: &[u8],
        now: MonoInstant,
        entropy: &mut impl Entropy,
    ) -> Result<Input, Error> {
        let index = self.flow_slot(flow)?;
        let now = self.time(now)?;
        let r = self.record(index)?;
        self.check_flow_source(r)?;
        if r.closing {
            return Err(Error::Closed);
        }
        let batch_deadline = match (r.batch.as_ref(), batch) {
            (Some(b), Some(serial)) if b.serial == serial => {
                if b.remaining == 0 {
                    return Err(Error::Conflict);
                }
                if b.expires <= now {
                    self.close_slot(index, Some(Error::Deadline));
                    return Err(Error::Deadline);
                }
                Some(b.expires)
            }
            (Some(_), None) => return Err(Error::WouldBlock),
            (None, None) => None,
            _ => return Err(Error::Stale),
        };
        if r.receipt.is_some() {
            return Err(Error::WouldBlock);
        }
        let mut af = r.af;
        let result = (|| {
            if bytes.len() > self.limits.peer_bytes {
                return Err(Error::TooLarge);
            }
            let profile = af.receive(bytes)?;
            let message = PeerMessage::decode_with_profile(bytes, profile)?;
            let expires = batch_deadline
                .or_else(|| now.checked_add(self.limits.input_lifetime))
                .ok_or(Error::Overflow)?;
            if let PeerMessage::Dns {
                reply: false,
                packet,
            } = message
            {
                return self.dns_start(index, packet, now, expires, entropy);
            }
            let headroom = self.tun.as_ref().ok_or(Error::NotReady)?.headroom;
            let tuple = self.select_tuple(index, message, profile, entropy)?;
            let forward = Forward::from_peer(tuple, message, profile)?;
            let n = forward.packet_len();
            if n > self.limits.packet_bytes {
                return Err(Error::TooLarge);
            }
            self.capacity(n.checked_add(headroom).ok_or(Error::Overflow)?)?;
            let input = Input {
                owner: self.stamp.clone(),
                serial: self.serial()?,
                slot: index,
            };
            let idle = now.checked_add(self.limits.idle).ok_or(Error::Overflow)?;
            self.queue_tun(flow, tuple, input.serial, expires, n, |packet| {
                forward.encode(packet)
            })?;
            self.edit_record(index, |r| {
                r.af = af;
                r.last = now;
                r.idle = idle;
                r.receipt = Some(Receipt::pending(input.serial, expires));
                if let Some((header, payload_len)) = forward.tcp() {
                    let flags = header[13];
                    r.tcp.syn |= flags & 2 != 0;
                    if r.syn_end.is_none() && flags & 0x12 == 2 {
                        let seq = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                        r.syn_end = Some(seq.wrapping_add(payload_len as u32).wrapping_add(1));
                    }
                    r.tcp.vpn_fin |= flags & 1 != 0;
                    r.tcp.reset |= flags & 4 != 0;
                }
            })?;
            Ok(input)
        })();
        if let Err(e) = result
            && e != Error::WouldBlock
        {
            self.close_slot(index, Some(e));
        }
        result
    }
}

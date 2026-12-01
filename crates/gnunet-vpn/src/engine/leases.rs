//! Actual bounded IPC response/address leases; no phantom route/connect success.
use super::*;

fn retain_lease(
    leases: &mut IndexedRows<'_, LeaseSlot>,
    expiry: &mut Expiry,
    activity: Option<MonoInstant>,
    row: usize,
    address: Address,
    lease: LeaseState,
) -> Result<(), Error> {
    let release = lease.release_gate(activity);
    leases.replace(row, address, lease)?;
    expiry.note_lease(release);
    Ok(())
}

impl<'id, 'store, 'bytes> Engine<'id, 'store, 'bytes> {
    fn allocation_address(
        &self,
        prefix: Prefix,
        victim: usize,
        now: AbsoluteTime,
    ) -> Result<Option<Address>, Error> {
        let start = number(prefix.network);
        let max = self
            .store
            .leases
            .capacity()
            .checked_add(self.store.flows.capacity())
            .and_then(|n| n.checked_add(4))
            .ok_or(Error::Overflow)?;
        let mask = prefix.mask()?;
        for offset in 1..=max {
            let Some(n) = start.checked_add(offset as u128) else {
                break;
            };
            if n & mask != start
                || (prefix.network.family() == Family::V4 && n > u128::from(u32::MAX))
            {
                break;
            }
            let candidate = address(prefix.network.family(), n);
            if candidate == prefix.interface
                || (prefix.network.family() == Family::V4
                    && prefix.bits < 31
                    && n | mask == u128::from(u32::MAX))
            {
                continue;
            }
            if self
                .store
                .leases
                .matching(|address| address.cmp(&candidate))
                .any(|(row, l)| row != victim && l.state.owns_address(now, self.last_activity))
            {
                continue;
            }
            // A lease may expire/evict, but an original active tuple still owns
            // its virtual address until its actual channel/packet debt retires.
            if self
                .store
                .flows
                .matching(|tuple| tuple.destination.cmp(&candidate))
                .next()
                .is_some()
            {
                continue;
            }
            return Ok(Some(candidate));
        }
        Ok(None)
    }

    fn available_lease(&self, now: AbsoluteTime) -> Option<usize> {
        self.store.leases.vacant().or_else(|| {
            self.store
                .leases
                .iter()
                .filter(|(_, l)| !l.state.owns_address(now, self.last_activity))
                .map(|(row, l)| (row, l.state.used))
                .min_by_key(|(_, used)| *used)
                .map(|(i, _)| i)
        })
    }

    const fn prefix(&self, family: Family) -> Option<Prefix> {
        match family {
            Family::V4 => self.limits.ipv4,
            Family::V6 => self.limits.ipv6,
        }
    }

    /// This family has a configured prefix backed by the original verified TUN.
    #[must_use]
    pub fn has_routed_prefix(&self, family: Family) -> bool {
        self.prefix(family).is_some() && self.current_tun().is_ok()
    }

    /// Observe a published local reply's same-family address and expiration.
    #[must_use]
    pub fn published_internet_address(
        &self,
        destination: Address,
        until: AbsoluteTime,
    ) -> Option<(Address, AbsoluteTime)> {
        self.current_tun().ok()?;
        self.store.leases.iter().find_map(|(_, entry)| {
            let lease = &entry.state;
            (lease.publication() == Some(LeasePublication::Published)
                && lease.target() == Target::Internet(destination)
                && entry.key.family() == destination.family()
                && lease.expires > until)
                .then_some((entry.key, lease.expires))
        })
    }

    /// Reserve a same-family Internet address for a native reply. Pass the
    /// original reservation to add to its group, or none to start one. The
    /// caller applies Internet access policy before asking the engine and must
    /// settle the group even on preparation or native failure.
    pub fn reserve_internet(
        &mut self,
        batch: Option<Reservation<'id>>,
        destination: Address,
        now: AbsoluteTime,
        expires: AbsoluteTime,
    ) -> Result<(Reservation<'id>, Address), Error> {
        if expires <= now || expires.is_never() {
            return Err(Error::Deadline);
        }
        self.current_tun()?;
        let prefix = self
            .prefix(destination.family())
            .ok_or(Error::Unavailable)?;
        let existing = batch
            .map(|token| self.reservation(token, LeasePublication::Reserved))
            .transpose()?;
        let row = self.available_lease(now).ok_or(Error::Capacity)?;
        let address = if let Some((address, _)) = self.published_internet_address(destination, now)
        {
            // Give this original reply its own address hold even when it
            // uses an address that another, already submitted reply exposed.
            address
        } else {
            self.allocation_address(prefix, row, now)?
                .ok_or(Error::Capacity)?
        };
        let original = if let Some(existing) = existing {
            existing
        } else {
            Reference {
                row,
                serial: self.serial()?,
            }
        };
        retain_lease(
            &mut self.store.leases,
            &mut self.expiry,
            self.last_activity,
            row,
            address,
            LeaseState {
                serial: original.serial,
                target: LeaseTarget::Native {
                    destination,
                    publication: LeasePublication::Reserved,
                },
                expires,
                used: now,
            },
        )?;
        Ok((Reservation(self.handle(original)), address))
    }

    fn reservation(
        &self,
        token: Reservation<'id>,
        phase: LeasePublication,
    ) -> Result<Reference, Error> {
        let original = self.reference(token.0)?;
        self.store
            .leases
            .get(original.row)
            .filter(|lease| lease.serial == original.serial && lease.publication() == Some(phase))
            .map(|_| original)
            .ok_or(Error::StaleGeneration)
    }

    /// Arm the whole original reply immediately before passing its bytes to a
    /// native source. A client may use the address before the acknowledgement
    /// arrives. No address becomes routable when validation of the reply fails.
    pub fn arm_reservations(
        &mut self,
        token: Reservation<'id>,
        now: AbsoluteTime,
    ) -> Result<(), Error> {
        self.current_tun()?;
        let original = self.reservation(token, LeasePublication::Reserved)?;
        if self
            .store
            .leases
            .iter()
            .any(|(_, lease)| lease.state.serial == original.serial && lease.state.expires <= now)
        {
            return Err(Error::Deadline);
        }
        for lease in self.store.leases.states_mut() {
            if lease.serial == original.serial
                && let Some(publication) = lease.publication_mut()
            {
                *publication = LeasePublication::Armed;
            }
        }
        Ok(())
    }

    /// The original board operation refused admission without submission.
    /// Keep its addresses pinned for retry, and disable their new flows until
    /// the group is armed again under the current time and route checks.
    pub fn defer_reservations(&mut self, token: Reservation<'id>) -> Result<(), Error> {
        let original = self.reservation(token, LeasePublication::Armed)?;
        for lease in self.store.leases.states_mut() {
            if lease.serial == original.serial
                && let Some(publication) = lease.publication_mut()
            {
                *publication = LeasePublication::Reserved;
            }
        }
        Ok(())
    }

    /// Settle this exact group. Only certified non-submission permits immediate
    /// release. Started flows still own their tuple and exclude the address
    /// from future allocation until their retirement.
    pub fn settle_reservations(
        &mut self,
        token: Reservation<'id>,
        outcome: ReservationOutcome,
    ) -> Result<(), Error> {
        let original = if outcome == ReservationOutcome::Unsent {
            self.reservation(token, LeasePublication::Reserved)
                .or_else(|_| self.reservation(token, LeasePublication::Armed))?
        } else {
            self.reservation(token, LeasePublication::Armed)?
        };
        let belongs = |lease: &LeaseState| {
            lease.serial == original.serial
                && matches!(
                    lease.publication(),
                    Some(LeasePublication::Reserved | LeasePublication::Armed)
                )
        };
        let publication = match outcome {
            ReservationOutcome::Unsent => {
                self.store.leases.remove_where(belongs);
                return Ok(());
            }
            ReservationOutcome::Submitted => LeasePublication::Published,
            ReservationOutcome::Uncertain { deadline } => LeasePublication::Uncertain(deadline),
        };
        for row in 0..self.store.leases.span() {
            let Some(entry) = self
                .store
                .leases
                .entry(row)
                .filter(|entry| belongs(&entry.state))
            else {
                continue;
            };
            let lease = &entry.state;
            let previous_row = if publication == LeasePublication::Published {
                self.store
                    .leases
                    .matching(|address| address.cmp(&entry.key))
                    .find_map(|(row, entry)| {
                        (entry.state.publication() == Some(LeasePublication::Published)
                            && entry.state.target() == lease.target())
                        .then_some(row)
                    })
            } else {
                None
            };
            if let Some(previous_row) = previous_row {
                let (expires, used) = (lease.expires, lease.used);
                let previous = self
                    .store
                    .leases
                    .get_mut(previous_row)
                    .ok_or(Error::StaleGeneration)?;
                previous.expires = previous.expires.max(expires);
                previous.used = previous.used.max(used);
                self.store
                    .leases
                    .remove(row)
                    .ok_or(Error::StaleGeneration)?;
            } else {
                let lease = self
                    .store
                    .leases
                    .get_mut(row)
                    .ok_or(Error::StaleGeneration)?;
                *lease.publication_mut().ok_or(Error::StaleGeneration)? = publication;
                self.expiry
                    .note_lease(lease.release_gate(self.last_activity));
            }
        }
        Ok(())
    }
    fn choose_address(
        &self,
        af: u32,
        victim: usize,
        now: AbsoluteTime,
    ) -> Result<Option<Address>, Error> {
        let family = if af == 0 {
            None
        } else {
            Some(self.limits.ipc_af.family(af)?)
        };
        if (family.is_none() || family == Some(Family::V4))
            && let Some(p) = self.limits.ipv4
            && let Some(a) = self.allocation_address(p, victim, now)?
        {
            return Ok(Some(a));
        }
        if (family.is_none() || family == Some(Family::V6))
            && let Some(p) = self.limits.ipv6
            && let Some(a) = self.allocation_address(p, victim, now)?
        {
            return Ok(Some(a));
        }
        Ok(None)
    }
    /// Admit the actual official redirection. Its response records address
    /// allocation only, never a discovered/connected exit, native packet write or
    /// remote application delivery. No OS-ready route means real AF_UNSPEC failure.
    pub fn redirect(
        &mut self,
        client: Client<'id>,
        request: WireRequest,
        now: AbsoluteTime,
    ) -> Result<Request<'id>, Error> {
        self.redirect_with_policy(client, request, now, Allocation::Allowed)
    }

    /// Respond to an original redirection denied by local policy with AF_UNSPEC.
    /// The response follows the same original client and retirement contract,
    /// without allocating or changing any lease.
    pub fn deny_redirect(
        &mut self,
        client: Client<'id>,
        request: WireRequest,
        now: AbsoluteTime,
    ) -> Result<Request<'id>, Error> {
        self.redirect_with_policy(client, request, now, Allocation::Denied)
    }

    fn redirect_with_policy(
        &mut self,
        client: Client<'id>,
        request: WireRequest,
        now: AbsoluteTime,
        policy: Allocation,
    ) -> Result<Request<'id>, Error> {
        let c = self.client_ref(client)?;
        request.encoded_len()?;
        let (expires, result_af, id, target) = match request {
            WireRequest::Internet {
                expires,
                result_af,
                request_id,
                destination,
                ..
            } => (
                expires,
                result_af,
                request_id,
                Target::Internet(destination),
            ),
            WireRequest::Service {
                expires,
                result_af,
                request_id,
                peer,
                service,
                ..
            } => (
                expires,
                result_af,
                request_id,
                Target::Service {
                    peer,
                    descriptor: service,
                },
            ),
        };
        let expires = AbsoluteTime::from_micros(expires);
        if id == [0; 8] {
            return Err(Error::InvalidInput);
        }
        if result_af != 0 {
            self.limits.ipc_af.family(result_af)?;
        }
        let list = self.store.clients[c.row]
            .state
            .as_ref()
            .ok_or(Error::StaleGeneration)?
            .requests;
        if self
            .store
            .requests
            .for_client(list)
            .any(|(_, request)| request.id == id)
        {
            return Err(Error::Conflict);
        }
        if self.store.requests.is_full() {
            return Err(Error::Capacity);
        }
        // Never silently retarget an unexpired virtual address retained by an
        // application. Bounded exhaustion returns official AF_UNSPEC failure.
        let address = if policy == Allocation::Allowed
            && expires > now
            && self.current_tun().is_ok()
            && let Some(row) = self.available_lease(now)
        {
            self.choose_address(result_af, row, now)?
                .map(|address| (row, address))
        } else {
            None
        };
        self.preflight(if address.is_some() { 2 } else { 1 })?;
        let mut bytes = [0; 32];
        let len = Response {
            request_id: id,
            address: address.map(|(_, address)| address),
        }
        .encode_with_profile(&mut bytes, self.limits.ipc_af)?;
        let len = u8::try_from(len).map_err(|_| Error::Overflow)?;
        let store = &mut self.store;
        let list = &mut store.clients[c.row]
            .state
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .requests;
        let reference = store.requests.insert(list, || {
            let serial = self.domain.issue()?;
            let lease = if let Some((row, address)) = address {
                let serial = self.domain.issue()?;
                retain_lease(
                    &mut store.leases,
                    &mut self.expiry,
                    self.last_activity,
                    row,
                    address,
                    LeaseState {
                        serial,
                        target: LeaseTarget::Redirect(target),
                        expires,
                        used: now,
                    },
                )?;
                Some(Reference { row, serial })
            } else {
                None
            };
            Ok(RequestState {
                serial,
                client: c,
                id,
                lease,
                bytes,
                len,
                status: Outcome::Buffered,
                attempt: None,
                canceled: false,
            })
        })?;
        Ok(Request(self.handle(reference)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Allocation {
    Allowed,
    Denied,
}

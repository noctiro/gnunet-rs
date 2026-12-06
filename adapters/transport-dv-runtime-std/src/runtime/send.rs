//! Prepare bounded outgoing packets and seal local BOX messages.
use super::*;
use gnunet_transport::communicator::SEND_PREFIX_LEN;

fn check_output_size(length: usize, maximum: usize, room: usize) -> Result<(), Protocol> {
    if length > maximum {
        Err(Protocol::TooLarge)
    } else if length > room {
        Err(Protocol::Capacity)
    } else {
        Ok(())
    }
}

fn allocate_output(
    length: usize,
    room: usize,
    allocate: impl FnOnce(usize) -> Result<FrameBuffer, Protocol>,
) -> Result<FrameBuffer, Protocol> {
    let spare = room.checked_sub(length).ok_or(Protocol::Capacity)?;
    let headroom = if spare >= SEND_PREFIX_LEN {
        SEND_PREFIX_LEN
    } else {
        0
    };
    let frame = allocate(headroom)?;
    if frame.retained_bytes() > room {
        return Err(Protocol::Capacity);
    }
    Ok(frame)
}

fn stage_box<T>(
    mut input: FrameInput<'_>,
    prefix: usize,
    room: usize,
    mut prepare: impl FnMut(&mut [u8]) -> Result<T, Error>,
) -> Result<(FrameBuffer, T), Error> {
    let len = prefix
        .checked_add(input.bytes().len())
        .ok_or(Protocol::Overflow)?;
    if let Some(staged) = input.try_take_buffer_with_prefix(prefix, room, &mut prepare)? {
        return Ok(staged);
    }
    let mut frame = allocate_output(len, room, |headroom| {
        FrameBuffer::copy_with_prefix(input.bytes(), prefix, headroom)
    })?;
    let prepared = prepare(&mut frame)?;
    Ok((frame, prepared))
}

impl<'id, 'source, 'pils, 'slots, 'out, J, const N: usize>
    Runtime<'id, 'source, 'pils, 'slots, 'out, J, N>
{
    pub(super) fn output_room(&self) -> Result<usize, Protocol> {
        if self.outputs.is_full() {
            Err(Protocol::Capacity)
        } else {
            Ok(self.packet_bytes.room())
        }
    }

    pub(super) fn output_buffer(&self, length: usize) -> Result<FrameBuffer, Protocol> {
        allocate_output(length, self.output_room()?, |headroom| {
            FrameBuffer::zeroed(length, headroom)
        })
    }

    /// Check one BOX's row and minimum byte cost before claiming a durable stamp.
    ///
    /// # Errors
    ///
    /// Returns `Capacity` while existing outputs occupy the budget, or
    /// `TooLarge` if this BOX cannot fit even when the Actor is empty.
    pub fn check_output_capacity(&self, wire_bytes: usize) -> Result<(), Protocol> {
        check_output_size(wire_bytes, self.limits.frame_bytes, self.output_room()?)
    }

    /// Whether this source still owns a certification job for this exact target.
    /// Readonly metadata for fair admission selection; it samples no clock and
    /// grants no source liveness, completed signature or native send admission.
    pub fn send_material_pending(&self, target: PeerId) -> bool {
        self.outputs.material_pending(target)
    }
    /// Real eligible-route selection -> fixed material lookup/PILS purpose30 ->
    /// AEAD official BOX. Clear input is retained only until actual seal. No raw
    /// LEARN/BOX nesting is accepted; partial writes never trigger another seal.
    pub fn send(
        &mut self,
        target: PeerId,
        origin: J,
        message: &[u8],
        stamp: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Token<'id>, Refused<J>> {
        self.send_inner(
            SendOptions {
                target,
                stamp,
                without_fc: false,
                original: None,
                policy: SendPolicy::Bidirectional,
                route: None,
            },
            origin,
            message.into(),
            entropy,
        )
    }
    /// Preserve original actual CORE/Engine job targets across route/cache/PILS
    /// waiting. Earlier waits never become a fresh actor-relative lifetime.
    pub fn send_with_budget(
        &mut self,
        target: PeerId,
        origin: J,
        message: &[u8],
        stamp: u64,
        entropy: &mut impl Entropy,
        original: Budget,
    ) -> Result<Token<'id>, Refused<J>> {
        self.send_inner(
            SendOptions {
                target,
                stamp,
                without_fc: false,
                original: Some(original),
                policy: SendPolicy::Bidirectional,
                route: None,
            },
            origin,
            message.into(),
            entropy,
        )
    }
    /// Admit a real original Engine packet, preserving control flags, original
    /// budgets, explicit evidence policy and optional exact eligible route.
    /// Transfers fitting storage on acceptance and retains no bytes on refusal.
    ///
    /// # Errors
    ///
    /// Returns the original origin on a source, route, budget or crypto refusal.
    pub fn send_with_options(
        &mut self,
        options: SendOptions<'id>,
        origin: J,
        frame: FrameInput<'_>,
        entropy: &mut impl Entropy,
    ) -> Result<Token<'id>, Refused<J>> {
        self.send_inner(options, origin, frame, entropy)
    }
    fn send_inner(
        &mut self,
        options: SendOptions<'id>,
        origin: J,
        frame: FrameInput<'_>,
        entropy: &mut impl Entropy,
    ) -> Result<Token<'id>, Refused<J>> {
        let SendOptions {
            target,
            stamp,
            without_fc,
            original,
            policy,
            route: expected_route,
        } = options;
        let admission: Result<_, Error> = (|| {
            self.live()?;
            if let Some(original) = original {
                original.check_native()?;
            }
            let message = Frame::decode(frame.bytes())?;
            if matches!(
                message.header().message_type().value(),
                dv::LEARN_TYPE | dv::BOX_TYPE
            ) {
                return Err(Protocol::Malformed.into());
            }
            let logical = self.now()?;
            let room = self.output_room()?;
            let mut bounds = self.bound(logical)?;
            let material_window = self.material_window();
            let neighbours = &self.neighbours;
            let now = self.monotonic()?;
            let route = match expected_route {
                Some(expected) => self
                    .routes
                    .select_id(expected, target, policy, now, |p| {
                        neighbours.first(p).is_some()
                    })
                    .map_err(|error| match error {
                        Protocol::StaleGeneration => Protocol::Stale,
                        other => other,
                    })?,
                None => self
                    .routes
                    .select(target, policy, now, |p| neighbours.first(p).is_some())?
                    .ok_or(Protocol::NotReady)?,
            };
            let (first, path) = route.path.split_first().ok_or(Protocol::Conflict)?;
            let route_hard = Instant::from_std(self.anchor)
                .checked_add(std::time::Duration::from_micros(route.until.0))
                .ok_or(Protocol::Overflow)?
                .min(self.source_hard);
            if Instant::now() >= route_hard {
                return Err(Protocol::Deadline.into());
            }
            let n = neighbours.first(*first).ok_or(Protocol::Stale)?.clone();
            let prefix = dv::box_overhead(path.len())?;
            let size = prefix
                .checked_add(frame.bytes().len())
                .ok_or(Protocol::Overflow)?;
            check_output_size(size, self.limits.frame_bytes, room)?;
            bounds.hard = bounds.hard.min(route_hard);
            if let Some(original) = original {
                bounds.until = bounds.until.min(original.until.as_micros());
                bounds.hard = bounds.hard.min(original.hard);
            }
            bounds.check(logical)?;
            let candidate = self.send.find(self.source, target, logical)?;
            // One original certification per target may be in flight. A
            // second command keeps its original Engine packet/budget until
            // this job completes or retires; no output buffer or competing
            // certificate is allocated for this zero-admission refusal.
            if candidate.is_none() {
                self.outputs.reserve_certification(target)?;
            }
            self.outputs.reserve()?;
            if !without_fc {
                self.outputs.reserve_ordered()?;
            }
            let token = self.instance.token()?;
            let (bytes, state) = stage_box(frame, prefix, room, |bytes| {
                // Recheck the fixed packet and material leases after allocation.
                bounds.check(logical)?;
                if let Some(hit) = candidate {
                    let task = self.source.task(hit.stamp(), logical, bounds.until)?;
                    let sealed = self.send.seal(
                        hit,
                        task,
                        logical,
                        cache::StagedBox {
                            route: path,
                            without_fc,
                            bytes,
                        },
                    )?;
                    if sealed.is_some() {
                        return Ok(OutputState::Ready);
                    }
                    self.outputs.reserve_certification(target)?;
                }
                let mut route = Vec::new();
                route
                    .try_reserve_exact(path.len())
                    .map_err(|_| Protocol::Capacity)?;
                route.extend_from_slice(path);
                let lease = material_window.lease(logical)?;
                let task = self.source.task(stamp, logical, lease.until)?;
                let prepared = task.prepare_seal(target, logical, entropy)?;
                lease.check(logical)?;
                let job = SealJob::begin(
                    prepared,
                    &mut self.client,
                    self.identity,
                    logical,
                    bounds.operation(),
                )?;
                Ok(OutputState::Seal {
                    job: Box::new(job),
                    lease,
                    route,
                })
            })?;
            Ok((token, n, bounds, state, bytes))
        })();
        match admission {
            Err(error) => Err(Refused { origin, error }),
            Ok((token, neighbour, bounds, state, bytes)) => {
                self.outputs.push(OutputRow {
                    token,
                    neighbour,
                    attribution: OutputAttribution::Local {
                        origin: Some(origin),
                        target,
                        without_fc,
                    },
                    bounds,
                    state,
                    bytes: self.packet_bytes.retain(bytes),
                    exposed: false,
                    queued: false,
                });
                Ok(token)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INNER: [u8; 4] = [0, 4, 0, 64];

    fn check(condition: bool) -> Result<(), Error> {
        if condition {
            Ok(())
        } else {
            Err(Protocol::Conflict.into())
        }
    }

    #[test]
    fn refusal_keeps_the_loan_and_acceptance_moves_it() -> Result<(), Error> {
        let prefix = dv::box_overhead(2)?;
        let mut staged = FrameBuffer::copy_from(&INNER, prefix + SEND_PREFIX_LEN)?;
        let room = staged.retained_bytes();
        let original = staged.as_ptr();
        let refused = stage_box(staged.input(), prefix, room, |draft| {
            check(draft[prefix..] == INNER)?;
            draft[..prefix].fill(0x42);
            Err::<(), _>(Protocol::WouldBlock.into())
        });
        check(matches!(
            refused,
            Err(Error::Protocol(Protocol::WouldBlock))
        ))?;
        check(staged.as_ptr() == original && *staged == INNER)?;

        let (mut boxed, ()) = stage_box(staged.input(), prefix, room, |_| Ok(()))?;
        check(staged.is_empty() && boxed.retained_bytes() == room)?;
        check(boxed[prefix..].as_ptr() == original)?;
        check(boxed[..prefix].iter().all(|&byte| byte == 0))?;
        check(
            boxed
                .input()
                .take_buffer_with_prefix(SEND_PREFIX_LEN, room)
                .is_some(),
        )
    }

    #[test]
    fn compact_box_fits_when_the_original_allocation_does_not() -> Result<(), Error> {
        let prefix = dv::box_overhead(1)?;
        let room = prefix + INNER.len();
        let mut staged = FrameBuffer::copy_from(&INNER, prefix + SEND_PREFIX_LEN)?;
        let (boxed, ()) = stage_box(staged.input(), prefix, room, |_| Ok(()))?;
        check(*staged == INNER && boxed[prefix..] == INNER && boxed.retained_bytes() == room)
    }
}

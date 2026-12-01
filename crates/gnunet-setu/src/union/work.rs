//! Bounded incremental estimator/filter/full-set work and validated peer input.
use super::{ElementSource, FullTransfer, Phase, Union, Work, cells, insert_hash, vector};
use crate::{
    Codec,
    ibf::Key,
    strata::{self, Strata},
    wire::{Peer, Status},
};
use alloc::{rc::Rc, vec::Vec};
use gnunet_types::Error;

pub use crate::mode::{Choice, choose};

impl Union {
    pub(super) fn receive_inner(
        &mut self,
        bytes: &[u8],
        codec: &mut impl Codec,
    ) -> Result<(), Error> {
        let peer = Peer::decode(bytes, self.abi)?;
        match peer {
            Peer::Strata {
                compressed,
                count,
                set_size,
                data,
            } => {
                if self.phase != Phase::ExpectStrata || self.work.is_some() {
                    return Err(Error::Malformed);
                }
                self.remote_size = set_size;
                self.remote_size_known = true;
                self.check_bounds()?;
                let raw_len = Strata::wire_len(count)?;
                let raw = if compressed {
                    let mut raw = super::bytes(raw_len)?;
                    if codec.decompress(data, &mut raw)? != raw_len {
                        return Err(Error::Malformed);
                    }
                    raw
                } else {
                    if data.len() != raw_len {
                        return Err(Error::Malformed);
                    }
                    let mut raw = vector(raw_len)?;
                    raw.extend_from_slice(data);
                    raw
                };
                self.phase = Phase::Estimating;
                self.work = Some(Work::Strata {
                    cells: cells(Strata::cell_count(count)?)?,
                    cursor: 0,
                    remote: Some((count, raw)),
                });
            }
            Peer::Ibf {
                size,
                offset,
                salt_field,
                counter_bits,
                data,
            } => self.receive_filter(
                size as usize,
                offset as usize,
                salt_field,
                counter_bits,
                data,
            )?,
            Peer::Full {
                request,
                remote_difference,
                remote_size,
                local_difference,
                ..
            } => {
                if self.options.force_delta == 1 {
                    return Err(Error::Unsupported);
                }
                if self.phase != Phase::ExpectIbf || self.work.is_some() {
                    return Err(Error::Malformed);
                }
                self.remote_size = u64::from(remote_size);
                self.remote_size_known = true;
                self.remote_diff = u64::from(remote_difference);
                self.local_diff = u64::from(local_difference);
                self.check_bounds()?;
                if request {
                    self.phase = Phase::FullSending;
                    self.work = Some(Work::Full {
                        cursor: 0,
                        leg: FullTransfer::Initial,
                    })
                } else {
                    self.phase = Phase::FullReceiving
                }
            }
            Peer::Inquiry { salt, keys } => {
                if !matches!(self.phase, Phase::Active | Phase::Passive) {
                    return Err(Error::Malformed);
                }
                // Preflight the complete frame before any response-side mutation.
                let mut offers = Vec::new();
                for raw in keys.as_chunks::<8>().0 {
                    let key = Key(self.order.read_u64(*raw)).unsalted(salt);
                    for element in self.members.by_key(key) {
                        let hash = *element.hash();
                        if self.offered.binary_search(&hash).is_err() && !offers.contains(&hash) {
                            offers.try_reserve(1).map_err(|_| Error::Capacity)?;
                            offers.push(hash)
                        }
                    }
                }
                self.reserve_output(
                    offers.len(),
                    offers.len().checked_mul(68).ok_or(Error::Capacity)?,
                )?;
                self.offered
                    .try_reserve(offers.len())
                    .map_err(|_| Error::Capacity)?;
                for hash in offers {
                    self.queue(Peer::Offer(&hash))?;
                    insert_hash(&mut self.offered, hash, self.limits.elements)?;
                }
            }
            Peer::Offer(hashes) => {
                if !matches!(self.phase, Phase::Active | Phase::Passive) {
                    return Err(Error::Malformed);
                }
                let mut requests = Vec::new();
                for raw in hashes.as_chunks::<64>().0 {
                    let hash: [u8; 64] = *raw;
                    if self.members.find(&hash).is_none()
                        && self.demands.binary_search(&hash).is_err()
                        && !requests.contains(&hash)
                    {
                        requests.try_reserve(1).map_err(|_| Error::Capacity)?;
                        requests.push(hash)
                    }
                }
                self.reserve_output(
                    requests.len(),
                    requests.len().checked_mul(68).ok_or(Error::Capacity)?,
                )?;
                self.demands
                    .try_reserve(requests.len())
                    .map_err(|_| Error::Capacity)?;
                if self
                    .demands
                    .len()
                    .checked_add(requests.len())
                    .is_none_or(|len| len > self.limits.elements)
                {
                    return Err(Error::Capacity);
                }
                for hash in requests {
                    self.queue(Peer::Demand(&hash))?;
                    insert_hash(&mut self.demands, hash, self.limits.elements)?;
                }
            }
            Peer::Demand(hashes) => {
                if !matches!(self.phase, Phase::Active | Phase::Passive | Phase::WaitDone) {
                    return Err(Error::Malformed);
                }
                let mut elements = Vec::new();
                let mut total = 0usize;
                for raw in hashes.as_chunks::<64>().0 {
                    let hash: [u8; 64] = *raw;
                    if self.sent.binary_search(&hash).is_ok()
                        || self.offered.binary_search(&hash).is_err()
                    {
                        return Err(Error::Replay);
                    }
                    let element = self.members.find(&hash).ok_or(Error::NotFound)?;
                    if elements.iter().any(|pending| Rc::ptr_eq(pending, element)) {
                        return Err(Error::Replay);
                    }
                    total = total
                        .checked_add(Peer::Element(element.borrowed()).encoded_len()?)
                        .ok_or(Error::Capacity)?;
                    elements.try_reserve(1).map_err(|_| Error::Capacity)?;
                    elements.push(element.clone())
                }
                self.reserve_output(elements.len(), total)?;
                if self.options.symmetric != 0 {
                    self.reserve_results(elements.len())?;
                }
                self.sent
                    .try_reserve(elements.len())
                    .map_err(|_| Error::Capacity)?;
                for element in elements {
                    self.queue(Peer::Element(element.borrowed()))?;
                    insert_hash(&mut self.sent, *element.hash(), self.limits.elements)?;
                    if self.options.symmetric != 0 {
                        self.push_result(Status::AddRemote, element);
                    }
                }
            }
            Peer::Element(element) => {
                if !matches!(
                    self.phase,
                    Phase::Active | Phase::Passive | Phase::WaitDone | Phase::Closing
                ) {
                    return Err(Error::Malformed);
                }
                self.received_element(element, ElementSource::Demand)?;
            }
            Peer::FullElement(element) => {
                if !matches!(self.phase, Phase::FullReceiving | Phase::FullSending) {
                    return Err(Error::Malformed);
                }
                self.received_element(element, ElementSource::Full)?;
            }
            Peer::Done => match self.phase {
                Phase::Passive => self.phase = Phase::WaitDone,
                Phase::Active if self.work.is_none() => self.phase = Phase::Closing,
                _ => return Err(Error::Malformed),
            },
            Peer::FullDone => match self.phase {
                Phase::FullReceiving => {
                    if self.options.byzantine == 1 && self.received_total as u64 != self.remote_size
                    {
                        return Err(Error::Authentication);
                    }
                    self.phase = Phase::WaitOver;
                    self.work = Some(Work::Full {
                        cursor: 0,
                        leg: FullTransfer::Return,
                    })
                }
                Phase::FullSending if self.work.is_none() => self.phase = Phase::Closing,
                _ => return Err(Error::Malformed),
            },
            Peer::Over => {
                if self.phase != Phase::WaitOver || self.work.is_some() || !self.demands.is_empty()
                {
                    return Err(Error::Malformed);
                }
                self.phase = Phase::Closing;
                self.over_queued = true;
                self.success_pending = true;
            }
            Peer::Operation { .. } => return Err(Error::Replay),
        }
        self.finish_progress()
    }
    pub(super) fn step_work(
        &mut self,
        work: &mut Work,
        codec: &mut impl Codec,
    ) -> Result<bool, Error> {
        match work {
            Work::Strata {
                cells: storage,
                cursor,
                remote,
            } => {
                let count = remote.as_ref().map_or(1, |(count, _)| *count);
                let original = self.members.original();
                if let Some(element) = original.elements().get(*cursor) {
                    Strata::view(storage, count, self.order)?.insert(element.key())?;
                    *cursor += 1;
                    return Ok(false);
                }
                let local_size = original.len() as u64;
                let local_bytes = original.bytes() as u64;
                if let Some((_, raw)) = remote {
                    let mut scratch = cells(strata::BUCKETS)?;
                    let local = Strata::view(storage, count, self.order)?;
                    let estimate = local.estimate_remote_raw(count, raw, &mut scratch)?;
                    self.remote_diff = estimate.positive;
                    self.local_diff = estimate.negative;
                    if self.remote_size == 0 {
                        self.remote_diff = 0;
                        self.local_diff = local_size
                    }
                    if local_size == 0 {
                        self.local_diff = 0;
                        self.remote_diff = self.remote_size
                    }
                    self.check_bounds()?;
                    let average = local_bytes.checked_div(local_size).unwrap_or(0);
                    let choice = choose(
                        average,
                        local_size,
                        self.remote_size,
                        self.remote_diff,
                        self.local_diff,
                        self.options,
                    )?;
                    match choice {
                        Choice::Differential => {
                            let size = crate::mode::initial_buckets(
                                self.remote_diff,
                                self.local_diff,
                                self.options.bucket_factor,
                            )?;
                            self.begin_ibf(size)?;
                        }
                        Choice::SendFull | Choice::RequestFull => {
                            let remote_difference =
                                u32::try_from(self.local_diff).map_err(|_| Error::TooLarge)?;
                            let local_difference =
                                u32::try_from(self.remote_diff).map_err(|_| Error::TooLarge)?;
                            let remote_size =
                                u32::try_from(local_size).map_err(|_| Error::TooLarge)?;
                            self.queue(Peer::Full {
                                request: choice == Choice::RequestFull,
                                remote_difference,
                                remote_size,
                                local_difference,
                                padding: &[0; 16],
                            })?;
                            if choice == Choice::SendFull {
                                self.phase = Phase::FullSending;
                                self.work = Some(Work::Full {
                                    cursor: 0,
                                    leg: FullTransfer::Initial,
                                })
                            } else {
                                self.phase = Phase::FullReceiving
                            }
                        }
                    }
                    Ok(true)
                } else {
                    let mut raw = super::bytes(Strata::wire_len(1)?)?;
                    Strata::view(storage, 1, self.order)?.write_raw(1, &mut raw)?;
                    let mut compressed = super::bytes(65535 - 13)?;
                    let len = codec.compress(&raw, &mut compressed)?;
                    compressed.truncate(len);
                    self.queue(Peer::Strata {
                        compressed: true,
                        count: 1,
                        set_size: local_size,
                        data: &compressed,
                    })?;
                    Ok(true)
                }
            }
            Work::Ibf(filter) => self.step_filter(filter),
            Work::Full { cursor, leg } => {
                let Some(element) = self.members.original().elements().get(*cursor) else {
                    self.queue(Peer::FullDone)?;
                    return Ok(true);
                };
                let returning = matches!(leg, FullTransfer::Return);
                if returning && self.members.local_seen(*cursor) {
                    *cursor += 1;
                    return Ok(false);
                }
                let element = element.clone();
                let frame = Peer::FullElement(element.borrowed());
                // Only the return leg proves this local element is missing remotely.
                let notify = returning && self.options.symmetric != 0;
                if notify {
                    self.reserve_output(1, frame.encoded_len()?)?;
                    self.reserve_results(1)?;
                }
                self.queue(frame)?;
                if notify {
                    self.push_result(Status::AddRemote, element);
                }
                *cursor += 1;
                Ok(false)
            }
        }
    }
}

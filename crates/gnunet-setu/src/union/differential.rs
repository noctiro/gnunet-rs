//! Incremental construction, transfer and peeling of one hosted IBF round.

use super::{Phase, Union, Work, bytes, cells, members::RoundKeys};
use crate::{
    ibf::{
        BUCKET_WIRE_BYTES, Cell, Decode, Ibf, Key,
        peel::{self, PeelIndex},
        slice_capacity,
    },
    mode::MIN_FILTER_BUCKETS,
    wire::{IbfSliceHeader, Peer},
};
use alloc::vec::Vec;
use gnunet_types::Error;

pub(super) struct IncomingFilter {
    cells: Vec<Cell>,
    received: usize,
    salt: u32,
    bits: u8,
}

pub(super) struct FilterWork {
    cells: Vec<Cell>,
    salt: u32,
    stage: Stage,
}

#[derive(Clone, Copy)]
enum BuildTarget {
    Send,
    Peel,
}

enum Stage {
    Build {
        keys: RoundKeys,
        target: BuildTarget,
    },
    Send {
        offset: usize,
        bits: u8,
    },
    Peel(Peel),
}

struct Peel {
    index: PeelIndex,
    bits: Vec<u8>,
    decoded: usize,
    last: Option<Key>,
    pending: Option<(Key, i8)>,
}

impl Peel {
    fn new(filter: &Ibf<'_>) -> Result<Self, Error> {
        let mut bits = bytes(peel::bytes(filter.len() as u32))?;
        let index = PeelIndex::start(filter, &mut bits)?;
        Ok(Self {
            index,
            bits,
            decoded: 0,
            last: None,
            pending: None,
        })
    }
}

impl Union {
    pub(super) fn receive_filter(
        &mut self,
        size: usize,
        offset: usize,
        salt_field: u16,
        counter_bits: u16,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.options.force_full == 1 {
            return Err(Error::Unsupported);
        }
        if !matches!(
            self.phase,
            Phase::ExpectIbf | Phase::Passive | Phase::ReceivingIbf
        ) || self.work.is_some()
        {
            return Err(Error::Malformed);
        }
        self.check_filter_size(size)?;
        if !(1..=64).contains(&counter_bits) {
            return Err(Error::Capacity);
        }
        let salt = self.abi.effective_salt(salt_field);
        let bits = counter_bits as u8;
        let count = data.len() / BUCKET_WIRE_BYTES;
        let end = offset
            .checked_add(count)
            .filter(|end| *end <= size)
            .ok_or(Error::Malformed)?;
        if self.receiving.is_none() {
            if offset != 0 {
                return Err(Error::Malformed);
            }
            self.receiving = Some(IncomingFilter {
                cells: cells(size)?,
                received: 0,
                salt,
                bits,
            });
            self.phase = Phase::ReceivingIbf;
        }
        let incoming = self.receiving.as_mut().ok_or(Error::Stale)?;
        if incoming.cells.len() != size
            || incoming.received != offset
            || incoming.salt != salt
            || incoming.bits != bits
        {
            return Err(Error::Malformed);
        }
        // Seed -remote as slices arrive. Building adds the local keys to these
        // same cells, so peeling still sees local minus remote.
        Ibf::view(&mut incoming.cells, self.options.hashes as u8, self.order)?
            .read_negated_slice(offset, count, bits, data)?;
        incoming.received = end;
        if end == size {
            let incoming = self.receiving.take().ok_or(Error::Stale)?;
            self.count_filter_round()?;
            self.work = Some(Work::Ibf(FilterWork {
                cells: incoming.cells,
                salt,
                stage: self.filter_build(BuildTarget::Peel),
            }));
            self.phase = Phase::Active;
        }
        Ok(())
    }

    pub(super) fn begin_ibf(&mut self, size: usize) -> Result<(), Error> {
        self.check_filter_size(size)?;
        self.count_filter_round()?;
        self.work = Some(Work::Ibf(FilterWork {
            cells: cells(size)?,
            salt: 0,
            stage: self.filter_build(BuildTarget::Send),
        }));
        self.phase = Phase::Passive;
        Ok(())
    }

    fn check_filter_size(&self, size: usize) -> Result<(), Error> {
        if !(MIN_FILTER_BUCKETS..=self.limits.ibf_buckets).contains(&size)
            || size < self.options.hashes as usize
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    fn count_filter_round(&mut self) -> Result<(), Error> {
        let next = self.retries.checked_add(1).ok_or(Error::Overflow)?;
        if next > self.limits.rounds {
            return Err(Error::Capacity);
        }
        self.retries = next;
        Ok(())
    }

    fn filter_build(&self, target: BuildTarget) -> Stage {
        // Freeze membership for this round even if an in-flight demand is
        // satisfied during an incremental build.
        Stage::Build {
            keys: self.members.round_keys(),
            target,
        }
    }

    pub(super) fn step_filter(&mut self, work: &mut FilterWork) -> Result<bool, Error> {
        let hashes = self.options.hashes as u8;
        match &mut work.stage {
            Stage::Build { keys, target } => {
                if let Some(key) = keys.next() {
                    Ibf::view(&mut work.cells, hashes, self.order)?
                        .insert(key.salted(work.salt))?;
                    return Ok(false);
                }
                work.stage = match target {
                    BuildTarget::Send => Stage::Send {
                        offset: 0,
                        bits: Ibf::view(&mut work.cells, hashes, self.order)?.max_counter_bits()?,
                    },
                    BuildTarget::Peel => {
                        Stage::Peel(Peel::new(&Ibf::view(&mut work.cells, hashes, self.order)?)?)
                    }
                };
                Ok(false)
            }
            Stage::Send { offset, bits } => {
                let size = work.cells.len();
                let count = (size - *offset).min(slice_capacity(self.limits.output_bytes));
                let payload_size = Ibf::wire_len(count)?;
                let header = IbfSliceHeader {
                    size: size as u32,
                    offset: *offset as u32,
                    salt_field: self.abi.salt_field(work.salt),
                    counter_bits: u16::from(*bits),
                };
                let order = self.order;
                self.queue_encoded(IbfSliceHeader::frame_len(payload_size)?, |abi, out| {
                    header
                        .encode_with(abi, payload_size, out, |out| {
                            Ibf::view(&mut work.cells, hashes, order)?
                                .encode_slice(*offset, count, *bits, out)
                                .map(drop)
                        })
                        .map(drop)
                })?;
                *offset += count;
                Ok(*offset == size)
            }
            Stage::Peel(progress) => {
                let outcome = if let Some((key, side)) = progress.pending {
                    Decode::Item { key, side }
                } else {
                    let mut filter = Ibf::view(&mut work.cells, hashes, self.order)?;
                    progress.index.peel(&mut filter, &mut progress.bits)?
                };
                match outcome {
                    Decode::Empty => {
                        self.queue(Peer::Done)?;
                        Ok(true)
                    }
                    Decode::Item { key, side } => {
                        if progress.pending.is_none() {
                            progress.decoded += 1;
                            if progress.decoded > work.cells.len() || progress.last == Some(key) {
                                let decoded = progress.decoded;
                                return self.retry_filter(work, decoded);
                            }
                            progress.last = Some(key);
                            progress.pending = Some((key, side));
                        }
                        match side {
                            1 => self.offer_key(key.unsalted(work.salt))?,
                            -1 => self.queue(Peer::Inquiry {
                                salt: work.salt,
                                keys: &self.order.u64(key.0),
                            })?,
                            _ => return Err(Error::Malformed),
                        }
                        progress.pending = None;
                        Ok(false)
                    }
                    Decode::Stalled => {
                        let decoded = progress.decoded;
                        self.retry_filter(work, decoded)
                    }
                }
            }
        }
    }

    fn retry_filter(&mut self, work: &mut FilterWork, decoded: usize) -> Result<bool, Error> {
        let next =
            crate::mode::retry_buckets(work.cells.len(), decoded, self.options.bucket_factor)?;
        self.check_filter_size(next)?;
        self.count_filter_round()?;
        if next > work.cells.capacity() {
            // A stalled filter is no longer needed. Release it before growing.
            work.cells = Vec::new();
            work.cells = cells(next)?;
        } else {
            work.cells.clear();
            work.cells.resize(next, Cell::EMPTY);
        }
        // The source's native salt truncation cannot carry small nonzero
        // salts on little-endian peers. Advance by growing the bucket count.
        work.salt = 0;
        work.stage = self.filter_build(BuildTarget::Send);
        self.phase = Phase::Passive;
        Ok(false)
    }
}

#[cfg(all(test, feature = "zlib"))]
mod tests {
    use super::*;
    use crate::{
        set::{Limits as SetLimits, Set},
        union::{Limits, MIN_OUTPUT_BYTES},
        wire::{Abi, Options},
        zlib::Zlib,
    };

    #[test]
    fn output_budget_limits_fragments_without_losing_progress() -> Result<(), Error> {
        let abi = Abi::native();
        let local = Set::new(SetLimits::default(), abi)?;
        let limits = Limits {
            output_frames: 1,
            output_bytes: MIN_OUTPUT_BYTES,
            ..Limits::default()
        };
        let buckets = 4_000;
        let mut union =
            Union::initiate(local.snapshot(), Options::default(), limits, [0; 64], None)?;
        let request = union.outbound().ok_or(Error::NotReady)?.transmission;
        union.sent(&request)?;
        union.begin_ibf(buckets)?;
        let mut codec = Zlib::new();
        let mut received = 0;
        let mut fragments = 0;
        while received < buckets {
            union.advance(&mut codec, 8)?;
            let frame = union.outbound().ok_or(Error::NotReady)?;
            assert!(frame.bytes.len() <= limits.output_bytes);
            let Peer::Ibf {
                size, offset, data, ..
            } = Peer::decode(frame.bytes, abi)?
            else {
                return Err(Error::Malformed);
            };
            assert_eq!(size as usize, buckets);
            assert_eq!(offset as usize, received);
            received += data.len() / BUCKET_WIRE_BYTES;
            fragments += 1;
            let ticket = frame.transmission;
            assert_eq!(union.advance(&mut codec, 8)?, 0);
            union.sent(&ticket)?;
        }
        assert_eq!(received, buckets);
        assert!(fragments > 1);
        Ok(())
    }
}

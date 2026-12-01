//! DNS and system reply admission, with bounded ownership transfer.

use super::{EffectKind, Limits};
use crate::{Error, Origin, Record, RecordData, records::bytes};
use alloc::vec::Vec;

pub(super) enum ReplyRecords<'data> {
    Borrowed(&'data [RecordData<'data>]),
    Owned(Vec<Record>),
}

pub(super) enum PreparedReply {
    Empty,
    Records(Vec<Record>),
    /// Input was valid but adding the DNS LEHO record would exceed the limits.
    OutputCapacity,
}

impl ReplyRecords<'_> {
    pub(super) fn prepare(
        self,
        kind: &EffectKind,
        limits: Limits,
        now: u64,
    ) -> Result<PreparedReply, Error> {
        let (origin, dns_name_bytes) = match kind {
            EffectKind::Dns(attempt) => (
                Origin::Dns(attempt.server()),
                Some(attempt.question().name().len()),
            ),
            EffectKind::System { .. } => (Origin::System, None),
            _ => return Err(Error::InvalidInput),
        };
        let measurement = match &self {
            Self::Borrowed(records) => measure(records.iter().copied(), origin, limits, now)?,
            Self::Owned(records) => {
                measure(records.iter().map(Record::as_data), origin, limits, now)?
            }
        };
        if measurement.live == 0 {
            return Ok(PreparedReply::Empty);
        }
        let needed = measurement.live + usize::from(dns_name_bytes.is_some());
        let received_and_synthetic = measurement
            .received_bytes
            .checked_add(dns_name_bytes.unwrap_or_default())
            .ok_or(Error::Overflow)?;
        if needed > limits.records || received_and_synthetic > limits.record_bytes {
            return Ok(PreparedReply::OutputCapacity);
        }
        let rows = match self {
            Self::Borrowed(records) => {
                let mut rows = record_slots(needed)?;
                for record in records.iter().copied().filter(|record| live(*record, now)) {
                    rows.push(Record::copy(record, origin)?);
                }
                rows
            }
            Self::Owned(mut records) => {
                records.retain_mut(|record| {
                    if !live(record.as_data(), now) {
                        return false;
                    }
                    record.origin = origin;
                    true
                });
                // The source limit counts expired payloads too. The retention
                // budget counts only live payloads plus the future LEHO value.
                let slack = limits.record_bytes
                    - measurement.live_bytes
                    - dns_name_bytes.unwrap_or_default();
                bound_payloads(&mut records, slack)?;
                if records.capacity() > limits.records {
                    let mut compact = record_slots(needed)?;
                    compact.append(&mut records);
                    records = compact;
                } else if records.capacity() < needed {
                    records
                        .try_reserve_exact(needed - records.len())
                        .map_err(|_| Error::Capacity)?;
                }
                if records.capacity() > limits.records {
                    return Err(Error::Capacity);
                }
                records
            }
        };
        Ok(PreparedReply::Records(rows))
    }
}

struct Measurement {
    received_bytes: usize,
    live_bytes: usize,
    live: usize,
}

fn measure<'data>(
    records: impl ExactSizeIterator<Item = RecordData<'data>>,
    origin: Origin,
    limits: Limits,
    now: u64,
) -> Result<Measurement, Error> {
    if records.len() > limits.records {
        return Err(Error::Capacity);
    }
    let dns = matches!(origin, Origin::Dns(_));
    let mut measurement = Measurement {
        received_bytes: 0,
        live_bytes: 0,
        live: 0,
    };
    for record in records {
        if dns && record.record_type.value() > u32::from(u16::MAX) {
            return Err(Error::Malformed);
        }
        record.validate_fixed_size()?;
        measurement.received_bytes = measurement
            .received_bytes
            .checked_add(record.data.len())
            .ok_or(Error::Overflow)?;
        if measurement.received_bytes > limits.record_bytes {
            return Err(Error::Capacity);
        }
        if live(record, now) {
            measurement.live_bytes += record.data.len();
            measurement.live += 1;
        }
    }
    Ok(measurement)
}

fn live(record: RecordData<'_>, now: u64) -> bool {
    record.has_relative_expiration() || record.expiration_time >= now
}

fn record_slots(needed: usize) -> Result<Vec<Record>, Error> {
    let mut rows = Vec::new();
    rows.try_reserve_exact(needed)
        .map_err(|_| Error::Capacity)?;
    Ok(rows)
}

fn bound_payloads(records: &mut [Record], mut slack: usize) -> Result<(), Error> {
    for record in records {
        if record.data.capacity() - record.data.len() > slack {
            record.data = bytes(&record.data)?;
        }
        slack = slack
            .checked_sub(record.data.capacity() - record.data.len())
            .ok_or(Error::Capacity)?;
    }
    Ok(())
}

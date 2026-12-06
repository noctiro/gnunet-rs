//! Official record framing and the reference implementation's padding rule.
use crate::{RecordFlags, RecordType};
use core::borrow::Borrow;
use gnunet_types::{Error, Rejected};

/// Bytes in one `NetworkRecord`: expiration64, data size16, flags16, type32.
pub const RECORD_HEADER_LEN: usize = 16;
/// Reference maximum encrypted record-data block size; block owners must enforce it.
///
/// The low-level record serializer itself also serves IPC and accepts a caller-selected
/// destination size, so this separate block-policy limit is not silently imposed there.
pub const MAX_BLOCK_SIZE: usize = 63 * 1024;

/// A borrowed official GNS resource record; expiration is in microseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordData<'a> {
    /// Absolute UTC microseconds, or relative microseconds when the flag says so.
    pub expiration_time: u64,
    /// DNS/GNS type, including unrecognized extension codepoints.
    pub record_type: RecordType,
    /// Full 16-bit flags, with unknown bits preserved.
    pub flags: RecordFlags,
    /// Borrowed value; serialization requires its length to fit the 16-bit field.
    pub data: &'a [u8],
}

impl<'a> RecordData<'a> {
    /// Exact unpadded size of this record, refusing a value not representable on wire.
    pub fn encoded_len(&self) -> Result<usize, Error> {
        record_len(self.data.len())
    }

    /// Validate the fixed-length A/AAAA/PKEY/EDKEY schemas only.
    ///
    /// Variable-length and unknown types retain their bytes for the owning
    /// interpreter; success does not mean an arbitrary record's value is valid.
    pub fn validate_fixed_size(&self) -> Result<(), Error> {
        if self
            .record_type
            .fixed_size()
            .is_some_and(|size| size != self.data.len())
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// Whether expiration is a relative microsecond duration.
    #[must_use]
    pub const fn has_relative_expiration(&self) -> bool {
        self.flags.contains(RecordFlags::RELATIVE_EXPIRATION)
    }

    /// Decode one record and return the unconsumed suffix.
    ///
    /// This is framing, not resolution policy: unknown flags/types and relative
    /// expiration are retained. A published encrypted block must separately
    /// convert relative expiration and omit private records.
    pub fn decode_prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), Error> {
        let header = input.get(..RECORD_HEADER_LEN).ok_or(Error::Truncated)?;
        let expiration_time =
            u64::from_be_bytes(header[..8].try_into().map_err(|_| Error::Truncated)?);
        let size = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let flags = RecordFlags::from_bits_preserve(u16::from_be_bytes([header[10], header[11]]));
        let record_type = RecordType::new(u32::from_be_bytes(
            header[12..16].try_into().map_err(|_| Error::Truncated)?,
        ));
        let end = RECORD_HEADER_LEN.checked_add(size).ok_or(Error::Overflow)?;
        let data = input.get(RECORD_HEADER_LEN..end).ok_or(Error::Truncated)?;
        Ok((
            Self {
                expiration_time,
                record_type,
                flags,
                data,
            },
            &input[end..],
        ))
    }

    /// Decode consecutive records in exactly the supplied bytes, without padding.
    /// A malformed record ends the stream with its framing error. For a counted
    /// or padded wire field, use [`RecordSet`] to check its full extent first.
    pub fn iter_unpadded(
        mut input: &'a [u8],
    ) -> impl core::iter::FusedIterator<Item = Result<Self, Error>> + Clone {
        core::iter::from_fn(move || (!input.is_empty()).then(|| Self::advance(&mut input))).fuse()
    }

    fn advance(input: &mut &'a [u8]) -> Result<Self, Error> {
        let (record, tail) = Self::decode_prefix(core::mem::take(input))?;
        *input = tail;
        Ok(record)
    }

    /// Write one unpadded record; refusal leaves all output unchanged.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        let len = self.encoded_len()?;
        let output = output.get_mut(..len).ok_or(Error::Capacity)?;
        self.write(output);
        Ok(len)
    }

    /// Write only the record header for the length of this record's data.
    /// Useful when the payload already occupies its final output region.
    /// Refusal leaves all output unchanged.
    pub fn encode_header(&self, output: &mut [u8]) -> Result<(), Error> {
        let size = u16::try_from(self.data.len()).map_err(|_| Error::TooLarge)?;
        let output = output.get_mut(..RECORD_HEADER_LEN).ok_or(Error::Capacity)?;
        self.write_header(size, output);
        Ok(())
    }

    fn write_header(&self, size: u16, output: &mut [u8]) {
        output[..8].copy_from_slice(&self.expiration_time.to_be_bytes());
        output[8..10].copy_from_slice(&size.to_be_bytes());
        output[10..12].copy_from_slice(&self.flags.bits().to_be_bytes());
        output[12..16].copy_from_slice(&self.record_type.value().to_be_bytes());
    }

    fn write(&self, output: &mut [u8]) {
        self.write_header(self.data.len() as u16, output);
        output[RECORD_HEADER_LEN..].copy_from_slice(self.data);
    }
}

/// Checked canonical encoding of borrowed record values, with no payload copy.
/// A caller can reserve the final frame before writing the records into it.
#[derive(Clone, Copy)]
pub struct RecordEncoding<'a> {
    records: &'a [RecordData<'a>],
    bytes: usize,
}

impl<'a> RecordEncoding<'a> {
    /// Check lengths and calculate the authoritative padded size for this set.
    pub fn new(records: &'a [RecordData<'a>]) -> Result<Self, Error> {
        Ok(Self {
            records,
            bytes: serialized_len(records)?,
        })
    }

    /// Exact byte count including canonical padding.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.bytes
    }

    /// Number of records in the original input.
    #[must_use]
    pub const fn count(self) -> usize {
        self.records.len()
    }

    /// Write the checked set, preserving unused output and refusing a short buffer.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let output = output.get_mut(..self.bytes).ok_or(Error::Capacity)?;
        write_records(self.records, output);
        Ok(self.bytes)
    }
}

impl core::fmt::Debug for RecordEncoding<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecordEncoding")
            .field("count", &self.count())
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

fn unpadded_len(records: &[RecordData<'_>]) -> Result<usize, Error> {
    let mut length = 0_usize;
    for record in records {
        length = length
            .checked_add(record.encoded_len()?)
            .ok_or(Error::Overflow)?;
    }
    Ok(length)
}

/// Canonical serialized size of one record whose value will be written in place.
///
/// # Errors
/// Rejects a value length that does not fit the official 16-bit field.
pub fn serialized_record_len(kind: RecordType, value_bytes: usize) -> Result<usize, Error> {
    padded_len(kind, record_len(value_bytes)?)
}

fn record_len(value_bytes: usize) -> Result<usize, Error> {
    let size = u16::try_from(value_bytes).map_err(|_| Error::TooLarge)?;
    RECORD_HEADER_LEN
        .checked_add(usize::from(size))
        .ok_or(Error::Overflow)
}

fn padded_len(first: RecordType, unpadded: usize) -> Result<usize, Error> {
    if first.is_zone_delegation() {
        Ok(unpadded)
    } else {
        unpadded.checked_next_power_of_two().ok_or(Error::Overflow)
    }
}

/// Reference `records_get_size`: pad to a power of two unless the **first**
/// record is PKEY or EDKEY. An empty set has size zero.
///
/// The first-record rule matches v0.29.1 even for mixed sets. This helper does
/// not validate the higher-level rule that a delegation is normally standalone.
/// Borrowed collections and single-pass record views need no temporary allocation.
///
/// # Errors
/// Returns an error when a record value exceeds its wire length or the total overflows.
pub fn serialized_len<'data, R>(records: impl IntoIterator<Item = R>) -> Result<usize, Error>
where
    R: Borrow<RecordData<'data>>,
{
    let mut records = records.into_iter();
    let Some(first) = records.next() else {
        return Ok(0);
    };
    let first = first.borrow();
    let mut length = first.encoded_len()?;
    for record in records {
        length = length
            .checked_add(record.borrow().encoded_len()?)
            .ok_or(Error::Overflow)?;
    }
    padded_len(first.record_type, length)
}

/// Write the reference implementation's canonical padded size, returning bytes
/// written and preserving the unused output suffix. Refusal changes no output.
pub fn serialize(records: &[RecordData<'_>], output: &mut [u8]) -> Result<usize, Error> {
    RecordEncoding::new(records)?.encode(output)
}

/// Match `records_serialize` with an explicit destination size: encode all
/// records then fill the remaining destination with zeroes.
///
/// The C function permits a caller-selected size larger than `records_get_size`;
/// this entry point preserves that behavior. Refusal changes no output.
pub fn serialize_to_size(records: &[RecordData<'_>], output: &mut [u8]) -> Result<usize, Error> {
    let required = unpadded_len(records)?;
    if output.len() < required {
        return Err(Error::Capacity);
    }
    write_records(records, output);
    Ok(output.len())
}

fn write_records(records: &[RecordData<'_>], mut output: &mut [u8]) {
    // Both callers check every record length and the complete output extent.
    for record in records {
        let len = RECORD_HEADER_LEN + record.data.len();
        let (record_out, tail) = output.split_at_mut(len);
        record.write(record_out);
        output = tail;
    }
    output.fill(0);
}

/// A completely validated borrowed serialized set with an explicit count.
///
/// Construction decodes at most the caller's `maximum_records` and checks zero
/// padding linearly in the supplied byte length; no record table or payload
/// allocation occurs. An encrypted-block owner must additionally apply
/// [`MAX_BLOCK_SIZE`]. Values are not interpreted or authenticated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordSet<'a> {
    wire: &'a [u8],
    record_bytes: usize,
    count: usize,
}

impl<'a> RecordSet<'a> {
    /// Validate a caller-supplied record count and canonical zero padding.
    ///
    /// The count is required when a record's entire 16-byte header is zero;
    /// automatic padding discovery cannot distinguish that record from padding.
    /// Unknown record types and flags remain intact. Nonzero trailing bytes are
    /// rejected, rather than silently ignored by the low-level C deserializer.
    pub fn parse(input: &'a [u8], count: usize, maximum_records: usize) -> Result<Self, Error> {
        if count > maximum_records {
            return Err(Error::Capacity);
        }
        let mut tail = input;
        for _ in 0..count {
            let (_, remaining) = RecordData::decode_prefix(tail)?;
            tail = remaining;
        }
        if tail.iter().any(|byte| *byte != 0) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            wire: input,
            record_bytes: input.len() - tail.len(),
            count,
        })
    }

    /// Discover count using the C reference's all-zero-header padding sentinel.
    ///
    /// A malformed record is reported as an error, whereas the C count helper
    /// returns zero on failure. The entire padding suffix must be zero. This
    /// cannot discover an all-zero record; use [`Self::parse`] when count is known.
    pub fn parse_padded(input: &'a [u8], maximum_records: usize) -> Result<Self, Error> {
        let (record_bytes, count) = Self::padded_bounds(input, maximum_records, |_| ())?;
        Ok(Self {
            wire: input,
            record_bytes,
            count,
        })
    }

    /// Visit records during framing and return the buffer exclusively on failure.
    ///
    /// This lets a decryption owner erase rejected plaintext without parsing the
    /// buffer twice. A visitor can accumulate provisional metadata; commit it
    /// only after success, since a later record or the padding can be malformed.
    ///
    /// # Errors
    /// Returns the framing error and the unchanged input buffer.
    pub fn parse_padded_mut_with(
        input: &'a mut [u8],
        maximum_records: usize,
        visit: impl FnMut(RecordData<'_>),
    ) -> Result<Self, Rejected<&'a mut [u8]>> {
        let (record_bytes, count) = match Self::padded_bounds(input, maximum_records, visit) {
            Ok(bounds) => bounds,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: input,
                });
            }
        };
        Ok(Self {
            wire: input,
            record_bytes,
            count,
        })
    }

    fn padded_bounds(
        input: &[u8],
        maximum_records: usize,
        mut visit: impl FnMut(RecordData<'_>),
    ) -> Result<(usize, usize), Error> {
        let mut tail = input;
        let mut count = 0_usize;
        while !tail.is_empty() {
            if tail.len() < RECORD_HEADER_LEN
                || tail[..RECORD_HEADER_LEN].iter().all(|byte| *byte == 0)
            {
                if tail.iter().any(|byte| *byte != 0) {
                    return Err(if tail.len() < RECORD_HEADER_LEN {
                        Error::Truncated
                    } else {
                        Error::Malformed
                    });
                }
                break;
            }
            if count == maximum_records {
                return Err(Error::Capacity);
            }
            let (record, remaining) = RecordData::decode_prefix(tail)?;
            visit(record);
            tail = remaining;
            count = count.checked_add(1).ok_or(Error::Overflow)?;
        }
        Ok((input.len() - tail.len(), count))
    }

    /// Validated number of records.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the set contains no records.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Encoded records without padding.
    #[must_use]
    pub fn record_bytes(&self) -> &'a [u8] {
        &self.wire[..self.record_bytes]
    }

    /// Zero padding following the records.
    #[must_use]
    pub fn padding(&self) -> &'a [u8] {
        &self.wire[self.record_bytes..]
    }

    /// Iterate borrowed records without creating an owned record table.
    #[must_use]
    pub fn iter(&self) -> RecordIter<'a> {
        RecordIter {
            remaining: self.record_bytes(),
            count: self.count,
        }
    }
}

/// Bounded borrowed iteration over the records of a validated [`RecordSet`].
#[derive(Clone)]
pub struct RecordIter<'a> {
    remaining: &'a [u8],
    count: usize,
}

impl<'a> Iterator for RecordIter<'a> {
    type Item = Result<RecordData<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.count == 0 {
            return None;
        }
        self.count -= 1;
        let record = RecordData::advance(&mut self.remaining);
        if record.is_err() {
            self.count = 0;
        }
        Some(record)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}

impl ExactSizeIterator for RecordIter<'_> {}
impl core::iter::FusedIterator for RecordIter<'_> {}

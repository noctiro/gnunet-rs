//! Prepared STORE frames for borrowed sets or native record values.
use super::{
    CString, KEY_LEN, MessageHeader, SET_PREFIX, STORE_PREFIX, SecretKeyView, StoreSet,
    encoded_sets_len, mt, p16, p32, write_sets,
};
use core::fmt;
use gnunet_gnsrecord::{RecordData, RecordEncoding};
use gnunet_types::Error;

const BODY_START: usize = STORE_PREFIX + KEY_LEN;

#[derive(Clone, Copy)]
enum Body<'a> {
    Sets(&'a [StoreSet<'a>]),
    Records {
        label: CString<'a>,
        records: RecordEncoding<'a>,
        count: u16,
    },
}

/// Checked original STORE layout that writes borrowed values directly into the final frame.
#[derive(Clone, Copy)]
pub struct StoreEncoding<'a> {
    body: Body<'a>,
    bytes: u16,
    count: u16,
}

impl<'a> StoreEncoding<'a> {
    /// Prepare every set as part of one frame, including an empty batch.
    pub fn from_sets(sets: &'a [StoreSet<'a>]) -> Result<Self, Error> {
        let bytes = encoded_sets_len(sets)?;
        let count = u16::try_from(sets.len()).map_err(|_| Error::TooLarge)?;
        Self::new(Body::Sets(sets), bytes, count)
    }

    /// Select the largest complete prefix under the byte and count limits.
    /// Apply the caller's preflight to each candidate considered, including
    /// the first candidate that exceeds the byte budget.
    ///
    /// # Errors
    /// Refuses a nonempty input if no whole set fits. Propagates owner preflight errors.
    pub fn prefix(
        sets: &'a [StoreSet<'a>],
        frame_bytes: usize,
        maximum_sets: u16,
        mut check: impl FnMut(StoreSet<'a>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        let room = frame_bytes
            .min(usize::from(u16::MAX))
            .checked_sub(BODY_START)
            .ok_or(Error::Capacity)?;
        let (mut count, mut bytes) = (0, 0usize);
        for &set in sets.iter().take(usize::from(maximum_sets)) {
            check(set)?;
            let next = bytes
                .checked_add(set.encoded_len()?)
                .ok_or(Error::Overflow)?;
            if next > room {
                break;
            }
            count += 1;
            bytes = next;
        }
        if count == 0 && !sets.is_empty() {
            return Err(Error::Capacity);
        }
        Self::new(Body::Sets(&sets[..usize::from(count)]), bytes, count)
    }

    /// Prepare one label replacement, including padding for native record values.
    /// An empty record slice produces the official deletion of that label.
    pub fn for_records(label: CString<'a>, records: &'a [RecordData<'a>]) -> Result<Self, Error> {
        let records = RecordEncoding::new(records)?;
        let count = u16::try_from(records.count()).map_err(|_| Error::TooLarge)?;
        let bytes = SET_PREFIX
            .checked_add(label.encoded_len())
            .and_then(|n| n.checked_add(records.encoded_len()))
            .ok_or(Error::Overflow)?;
        Self::new(
            Body::Records {
                label,
                records,
                count,
            },
            bytes,
            1,
        )
    }

    fn new(body: Body<'a>, bytes: usize, count: u16) -> Result<Self, Error> {
        let total = BODY_START.checked_add(bytes).ok_or(Error::Overflow)?;
        let bytes = u16::try_from(total).map_err(|_| Error::TooLarge)?;
        Ok(Self { body, bytes, count })
    }

    /// Exact number of whole sets selected for this frame.
    #[must_use]
    pub const fn count(self) -> u16 {
        self.count
    }

    /// Complete official frame length including the request header and zone key.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.bytes as usize
    }

    /// Write the frame into caller-owned sensitive storage. An undersized
    /// destination is refused before writing; any trailing output is untouched.
    pub fn encode(
        self,
        rid: u32,
        zone: SecretKeyView<'_>,
        single_tx: u16,
        reserved: u16,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let bytes = self.encoded_len();
        let out = out.get_mut(..bytes).ok_or(Error::Capacity)?;
        MessageHeader::from_total_size(mt::NAMESTORE_RECORD_STORE, bytes)?.encode(out)?;
        p32(out, 4, rid);
        let body = fields(out, zone, single_tx, reserved, self.count);
        match self.body {
            Body::Sets(sets) => write_sets(sets, body)?,
            Body::Records {
                label,
                records,
                count,
            } => {
                records.encode(set_fields(
                    body,
                    label,
                    records.encoded_len() as u16,
                    count,
                    0,
                ))?;
            }
        }
        Ok(bytes)
    }
}

impl fmt::Debug for StoreEncoding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreEncoding")
            .field("count", &self.count)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

pub(super) fn fields<'out>(
    out: &'out mut [u8],
    zone: SecretKeyView<'_>,
    single_tx: u16,
    reserved: u16,
    count: u16,
) -> &'out mut [u8] {
    p16(out, 8, reserved);
    p16(out, 10, single_tx);
    p16(out, 12, count);
    p16(out, 14, KEY_LEN as u16);
    out[STORE_PREFIX..BODY_START].copy_from_slice(zone.expose_serialized());
    &mut out[BODY_START..]
}

pub(super) fn set_fields<'out>(
    out: &'out mut [u8],
    label: CString<'_>,
    record_bytes: u16,
    record_count: u16,
    reserved: u16,
) -> &'out mut [u8] {
    p16(out, 0, label.encoded_len() as u16);
    p16(out, 2, record_bytes);
    p16(out, 4, record_count);
    p16(out, 6, reserved);
    let split = SET_PREFIX + label.encoded_len();
    label.put(&mut out[SET_PREFIX..split]);
    &mut out[split..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::official::{
        identity::KeyType,
        namestore::{RecordSets, Records, Request, encode_sets},
    };
    use gnunet_gnsrecord::{RecordFlags, RecordType};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions compare complete frames and untouched buffers."
    )]
    fn prepared_store_matches_preencoded_wire() -> Result<(), Error> {
        let mut mock = [0x42; KEY_LEN];
        mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
        let zone = SecretKeyView::new(&mock)?;
        let record = RecordData {
            expiration_time: 0x0102030405060708,
            flags: RecordFlags::PRIVATE,
            record_type: RecordType::A,
            data: &[192, 0, 2, 1],
        };
        let delegation = RecordData {
            record_type: RecordType::PKEY,
            data: &[0x41; 32],
            ..record
        };
        let label = CString::new(b"alpha")?;
        let deleted = StoreSet {
            label: CString::new(b"beta")?,
            records: Records::empty()?,
            reserved: 7,
        };
        for (record, expected_len) in [(record, 32), (delegation, 48)] {
            let mut payload = [0; 48];
            let n = record.encode(&mut payload)?;
            let records = [record];
            let set = StoreSet {
                label,
                records: Records::new(&payload[..expected_len], 1)?,
                reserved: 0,
            };
            let sets = [set, deleted];
            for (input, count, prepared) in [
                (&sets[..1], 1, StoreEncoding::for_records(label, &records)?),
                (&sets[..], 2, StoreEncoding::from_sets(&sets)?),
            ] {
                let mut body = [0; 128];
                let size = encode_sets(input, &mut body)?;
                let sets = RecordSets::new(&body[..size], count)?;
                let mut expected = [0; 160];
                let len = Request::Store {
                    rid: 0x01020304,
                    zone,
                    single_tx: 1,
                    reserved: 9,
                    sets,
                }
                .encode(&mut expected)?;
                assert_eq!(prepared.encoded_len(), len);
                assert_eq!(prepared.count(), sets.count());
                let mut out = [0x55; 160];
                assert_eq!(
                    prepared.encode(0x01020304, zone, 1, 9, &mut out[..len - 1]),
                    Err(Error::Capacity)
                );
                assert_eq!(out, [0x55; 160]);
                assert_eq!(prepared.encode(0x01020304, zone, 1, 9, &mut out)?, len);
                assert_eq!(out[..len], expected[..len]);
                assert!(out[len..].iter().all(|&byte| byte == 0x55));
                let Request::Store { sets, .. } = Request::decode(&out[..len])? else {
                    return Err(Error::Malformed);
                };
                let encoded = sets.iter().next().ok_or(Error::Malformed)??.records;
                assert_eq!(encoded.bytes().len(), expected_len);
                assert_eq!(encoded.bytes()[..n], payload[..n]);
                assert!(encoded.bytes()[n..].iter().all(|&byte| byte == 0));
            }
        }
        Ok(())
    }
}

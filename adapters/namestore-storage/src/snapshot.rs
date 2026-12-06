//! Private Rust raw-body codec under the independent Namestore disk namespace.
//! This is never a local/P2P protocol, C database format or migration layer.
use gnunet_namestore::{Limits, OwnedRecords, Row, SecretKey, Snapshot, Zone};
use gnunet_snapshot_host::backend::{Body, RecoveryBody};
use gnunet_types::Error as Fault;
use std::{
    io::{self, Write},
    num::NonZeroU64,
};
use zeroize::Zeroizing;

use crate::Error;
const MAGIC: &[u8; 8] = b"GNMCORE2";
/// Minimum canonical NAMESTORE snapshot body, with no inventory rows.
pub const MIN_BODY_BYTES: usize = MAGIC.len() + size_of::<u32>();
/// Default maximum canonical NAMESTORE snapshot body.
pub const DEFAULT_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Maximum configurable canonical NAMESTORE snapshot body.
pub const MAX_BODY_BYTES: usize = gnunet_snapshot_host::backend::Limits::MAX_BODY_BYTES;
const ROW_PREFIX: usize = 64;

/// Retain a checked after-image for streaming serialization by the writer.
///
/// # Errors
/// Returns a capacity or overflow error if the body cannot be represented
/// within its canonical field widths and the supplied byte limit.
pub fn encode_snapshot(snapshot: &Snapshot, maximum: usize) -> Result<Body, Fault> {
    let mut length = MIN_BODY_BYTES;
    let count = u32::try_from(snapshot.rows().len()).map_err(|_| Fault::Capacity)?;
    for row in snapshot.rows() {
        let records = row.records().serialized();
        u16::try_from(row.label().len()).map_err(|_| Fault::Capacity)?;
        u32::try_from(records.len()).map_err(|_| Fault::Capacity)?;
        if let Some(hint) = row.hint() {
            u32::try_from(hint.len()).map_err(|_| Fault::Capacity)?;
        }
        length = length
            .checked_add(ROW_PREFIX)
            .and_then(|n| n.checked_add(row.label().len()))
            .and_then(|n| n.checked_add(records.len()))
            .and_then(|n| n.checked_add(row.hint().map_or(0, <[u8]>::len)))
            .ok_or(Fault::Overflow)?;
    }
    if length > maximum {
        return Err(Fault::Capacity);
    }
    // Retain the actual after-image and its retention credit. The reactor
    // preflights sizes; only the writer serializes or visits the record bytes.
    let snapshot = snapshot.clone();
    Ok(Body::encoded(length, move |out| {
        write(&snapshot, count, out)
    }))
}

fn write(snapshot: &Snapshot, count: u32, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(MAGIC)?;
    out.write_all(&count.to_be_bytes())?;
    for row in snapshot.rows() {
        let records = row.records();
        let bytes = records.serialized();
        let mut prefix = Zeroizing::new([0; ROW_PREFIX]);
        prefix[..8].copy_from_slice(&row.serial().to_be_bytes());
        prefix[8..44].copy_from_slice(row.zone().secret().expose_serialized());
        prefix[44..46].copy_from_slice(&(row.label().len() as u16).to_be_bytes());
        prefix[46..48].copy_from_slice(&records.count().to_be_bytes());
        prefix[48..52].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
        prefix[52..56].copy_from_slice(
            &row.hint()
                .map_or(u32::MAX, |h| h.len() as u32)
                .to_be_bytes(),
        );
        prefix[56..].copy_from_slice(&row.withdrawal().map_or(0, NonZeroU64::get).to_be_bytes());
        out.write_all(prefix.as_slice())?;
        out.write_all(row.label())?;
        out.write_all(bytes)?;
        if let Some(hint) = row.hint() {
            out.write_all(hint)?;
        }
    }
    Ok(())
}

pub(crate) fn decode(body: &mut RecoveryBody<'_>, limits: Limits) -> Result<Vec<Row>, Error> {
    require(body, MIN_BODY_BYTES)?;
    let mut head = [0; MIN_BODY_BYTES];
    body.read_exact(&mut head)?;
    if &head[..MAGIC.len()] != MAGIC {
        return Err(Fault::Storage.into());
    }
    let count = usize::try_from(u32::from_be_bytes(field(&head[MAGIC.len()..])?))
        .map_err(|_| Fault::Capacity)?;
    if count > limits.rows {
        return Err(Fault::Capacity.into());
    }
    if count > body.remaining() / ROW_PREFIX {
        return Err(Fault::Storage.into());
    }
    let mut rows = Vec::new();
    rows.try_reserve_exact(count).map_err(|_| Fault::Capacity)?;
    for _ in 0..count {
        rows.push(read_row(body, limits)?);
    }
    if body.remaining() != 0 {
        return Err(Fault::Storage.into());
    }
    Ok(rows)
}

fn read_row(body: &mut RecoveryBody<'_>, limits: Limits) -> Result<Row, Error> {
    require(body, ROW_PREFIX)?;
    let mut prefix = Zeroizing::new([0; ROW_PREFIX]);
    body.read_exact(prefix.as_mut_slice())?;
    let serial = u64::from_be_bytes(field(&prefix[..8])?);
    let label_len = usize::from(u16::from_be_bytes(field(&prefix[44..46])?));
    let count = u16::from_be_bytes(field(&prefix[46..48])?);
    let records_len =
        u16::try_from(u32::from_be_bytes(field(&prefix[48..52])?)).map_err(|_| Fault::Capacity)?;
    let hint_len = match u32::from_be_bytes(field(&prefix[52..56])?) {
        u32::MAX => None,
        len => Some(usize::try_from(len).map_err(|_| Fault::Capacity)?),
    };
    let withdrawal = NonZeroU64::new(u64::from_be_bytes(field(&prefix[56..])?));
    if label_len > limits.label_bytes
        || usize::from(count) > limits.records_per_set
        || usize::from(records_len) > limits.record_bytes
        || hint_len.is_some_and(|len| len > limits.hint_bytes)
    {
        return Err(Fault::Capacity.into());
    }
    let payload = label_len
        .checked_add(usize::from(records_len))
        .and_then(|len| len.checked_add(hint_len.unwrap_or(0)))
        .ok_or(Fault::Overflow)?;
    require(body, payload)?;
    let zone = Zone::new(SecretKey::from_serialized(&prefix[8..44])?);
    let mut label = blank(label_len)?;
    body.read_exact(&mut label)?;
    let records = OwnedRecords::read_serialized(count, records_len, |bytes| {
        body.read_exact(bytes).map_err(Error::from)
    })?;
    let hint = hint_len
        .map(|len| -> Result<_, Error> {
            let mut bytes = Zeroizing::new(blank(len)?);
            body.read_exact(&mut bytes)?;
            Ok(bytes)
        })
        .transpose()?;
    Ok(Row::restore(
        zone, label, records, hint, serial, withdrawal,
    )?)
}

fn require(body: &RecoveryBody<'_>, len: usize) -> Result<(), Fault> {
    if len > body.remaining() {
        return Err(Fault::Storage);
    }
    Ok(())
}

fn field<const N: usize>(bytes: &[u8]) -> Result<[u8; N], Fault> {
    bytes.try_into().map_err(|_| Fault::Storage)
}

fn blank(len: usize) -> Result<Vec<u8>, Fault> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| Fault::Capacity)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

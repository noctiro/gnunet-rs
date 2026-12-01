//! Private IDENTITY body within the shared snapshot envelope.

use crate::Error;
use gnunet_identity::{Ego, KEY_LEN, Limits, SecretKey, Snapshot};
use gnunet_resources::try_reserve_bounded;
use gnunet_snapshot_host::backend::{Body, RecoveryBody};
use gnunet_types::Error as Fault;
use std::io::{self, Write};
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 8] = b"GIDCORE1";
pub(crate) const EMPTY_BYTES: usize = MAGIC.len() + size_of::<u32>();
pub(crate) const ROW_BYTES: usize = size_of::<u16>() + KEY_LEN;

pub(crate) fn prepare(snapshot: &Snapshot, limit: usize) -> Result<Body, Fault> {
    let mut len = EMPTY_BYTES;
    let count = u32::try_from(snapshot.egos().len()).map_err(|_| Fault::Capacity)?;
    for ego in snapshot.egos() {
        u16::try_from(ego.name().len()).map_err(|_| Fault::Capacity)?;
        len = len
            .checked_add(ROW_BYTES)
            .and_then(|n| n.checked_add(ego.name().len()))
            .ok_or(Fault::Overflow)?;
    }
    if len > limit {
        return Err(Fault::Capacity);
    }
    let snapshot = snapshot.clone();
    Ok(Body::encoded(len, move |out| write(&snapshot, count, out)))
}

fn write(snapshot: &Snapshot, count: u32, out: &mut dyn Write) -> io::Result<()> {
    out.write_all(MAGIC)?;
    out.write_all(&count.to_be_bytes())?;
    for ego in snapshot.egos() {
        let name = ego.name();
        out.write_all(&(name.len() as u16).to_be_bytes())?;
        out.write_all(name)?;
        out.write_all(ego.key().expose_serialized())?;
    }
    Ok(())
}

pub(crate) fn decode(body: &mut RecoveryBody<'_>, limits: Limits) -> Result<Vec<Ego>, Error> {
    if body.remaining() < EMPTY_BYTES {
        return Err(Fault::Storage.into());
    }
    let mut magic = [0; MAGIC.len()];
    let mut count = [0; size_of::<u32>()];
    body.read_exact(&mut magic)?;
    body.read_exact(&mut count)?;
    if &magic != MAGIC {
        return Err(Fault::Storage.into());
    }
    let count = usize::try_from(u32::from_be_bytes(count)).map_err(|_| Fault::Capacity)?;
    if count > limits.egos {
        return Err(Fault::Capacity.into());
    }
    if count > body.remaining() / ROW_BYTES {
        return Err(Fault::Storage.into());
    }
    let mut egos = Vec::new();
    egos.try_reserve_exact(count).map_err(|_| Fault::Capacity)?;
    let mut name = Zeroizing::new(Vec::new());
    let mut key = Zeroizing::new([0; KEY_LEN]);
    let name_limit = limits.name_bytes.min(usize::from(u16::MAX));
    for _ in 0..count {
        let mut len = [0; size_of::<u16>()];
        if body.remaining() < ROW_BYTES {
            return Err(Fault::Storage.into());
        }
        body.read_exact(&mut len)?;
        let len = usize::from(u16::from_be_bytes(len));
        if len > name_limit {
            return Err(Fault::Capacity.into());
        }
        if len + KEY_LEN > body.remaining() {
            return Err(Fault::Storage.into());
        }
        if len > name.len() {
            if len > name.capacity() {
                name.zeroize();
            }
            let additional = len - name.len();
            try_reserve_bounded(&mut name, name_limit, additional)?;
            name.resize(len, 0);
        }
        let name = &mut name[..len];
        body.read_exact(name)?;
        body.read_exact(key.as_mut_slice())?;
        egos.push(Ego::new(name, SecretKey::new(*key)?)?);
    }
    if body.remaining() != 0 {
        return Err(Fault::Storage.into());
    }
    Ok(egos)
}

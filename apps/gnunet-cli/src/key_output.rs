//! Explicit private-key output shared by IDENTITY and NAMESTORE.

use gnunet::{
    clients::identity::{SecretKey, ipc},
    gnsrecord,
    types::Error as Fault,
};
use serde_json::Value;
use std::{error::Error, io::Write};
use zeroize::Zeroizing;

pub(crate) const TEXT_LEN: usize = (ipc::KEY_LEN * 8).div_ceil(5);

pub(crate) fn encoded(key: &SecretKey) -> Result<Zeroizing<[u8; TEXT_LEN]>, Fault> {
    let mut bytes = Zeroizing::new([0; TEXT_LEN]);
    let used = gnsrecord::encode_base32(key.expose_serialized(), &mut bytes[..])?;
    if used != TEXT_LEN {
        return Err(Fault::Malformed);
    }
    Ok(bytes)
}

/// Stream a private key from a zeroizing fixed buffer without putting it in an
/// owned JSON value or string. The caller supplies only public row fields.
pub(crate) fn json_row(
    out: &mut impl Write,
    public: &Value,
    key: &SecretKey,
) -> Result<(), Box<dyn Error>> {
    if public.as_object().is_none_or(|object| object.is_empty()) {
        return Err(Fault::InvalidInput.into());
    }
    let bytes = encoded(key)?;
    let mut prefix = serde_json::to_vec(public)?;
    if prefix.pop() != Some(b'}') {
        return Err(Fault::InvalidInput.into());
    }
    out.write_all(&prefix)?;
    out.write_all(b",\"private_key\":\"")?;
    out.write_all(&bytes[..])?;
    out.write_all(b"\"}\n")?;
    out.flush()?;
    Ok(())
}

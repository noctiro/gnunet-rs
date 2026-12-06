//! Bind an immutable spool object to its canonical DATASTORE PUT bytes.

use super::{BlockOptions, Cause, Repository, plan};
use gnunet_datastore_host::{DataHeader, PreparedPut, PutBuffer};
use gnunet_types::Error;
use gnunet_wire::official::datastore::{DATA_LEN, MAX_VALUE_BYTES};

fn header(put: &plan::Put, blocks: BlockOptions) -> DataHeader<'_> {
    DataHeader {
        reservation: 0,
        kind: put.kind,
        priority: blocks.priority,
        anonymity: blocks.anonymity,
        replication: blocks.replication,
        uid: 0,
        expiration: blocks.expiration,
        key: &put.key,
    }
}

fn read_value(repo: &mut Repository, put: &plan::Put, output: &mut [u8]) -> Result<(), Cause> {
    if output.len() != put.payload.bytes {
        return Err(plan::Error::Binding.into());
    }
    let used = repo
        .read_payload(&put.payload.hash, output)
        .map_err(plan::Error::Host)?;
    if used != output.len() {
        return Err(plan::Error::Binding.into());
    }
    Ok(())
}

pub(super) fn prepare(
    repo: &mut Repository,
    put: &plan::Put,
    blocks: BlockOptions,
    mut buffer: PutBuffer,
) -> Result<PreparedPut, Cause> {
    read_value(repo, put, buffer.value_mut())?;
    Ok(buffer.prepare(header(put, blocks))?)
}

pub(super) fn historical_hash(
    repo: &mut Repository,
    put: &plan::Put,
    blocks: BlockOptions,
    scratch: &mut Vec<u8>,
) -> Result<[u8; 64], Cause> {
    if put.payload.bytes > MAX_VALUE_BYTES {
        return Err(Error::TooLarge.into());
    }
    let size = DATA_LEN + put.payload.bytes;
    scratch
        .try_reserve(size.saturating_sub(scratch.len()))
        .map_err(|_| Error::Capacity)?;
    scratch.resize(size, 0);
    read_value(repo, put, &mut scratch[DATA_LEN..])?;
    header(put, blocks).encode_put(scratch)?;
    Ok(gnunet_crypto::hash512(scratch))
}

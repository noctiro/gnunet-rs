//! Complete original search metadata, framed by the download manifest.
use super::{MAX_EVENT_BYTES, ModelError, Reader, Writer};
use crate::search::MetadataItem;
use gnunet_fs::metadata as md;
use std::{mem::size_of, sync::Arc};

const LIMITS: md::Limits = md::Limits {
    max_coded_bytes: MAX_EVENT_BYTES,
    max_plain_bytes: MAX_EVENT_BYTES - md::HEADER_BYTES,
    max_entries: MAX_EVENT_BYTES / size_of::<MetadataItem>(),
};

fn bound_retained(entries: usize, plain: usize) -> Result<(), ModelError> {
    if entries
        .checked_mul(size_of::<MetadataItem>())
        .and_then(|fixed| fixed.checked_add(plain))
        .is_none_or(|bytes| bytes > MAX_EVENT_BYTES)
    {
        return Err(ModelError::Limit);
    }
    Ok(())
}

pub(super) fn put(w: &mut Writer, items: &[MetadataItem]) -> Result<(), ModelError> {
    if items.len() > LIMITS.max_entries {
        return Err(ModelError::Limit);
    }
    let plain_bytes = items.iter().try_fold(0usize, |bytes, item| {
        bytes
            .checked_add(item.item().encoded_len()?)
            .ok_or(ModelError::Limit)
    })?;
    bound_retained(items.len(), plain_bytes)?;
    let remaining = MAX_EVENT_BYTES - w.0.len();
    let max_output_bytes = remaining.saturating_sub(size_of::<u32>());
    if plain_bytes.saturating_add(md::HEADER_BYTES) > max_output_bytes {
        return Err(ModelError::Limit);
    }
    let mut records = Vec::new();
    records
        .try_reserve_exact(items.len())
        .map_err(|_| ModelError::Limit)?;
    records.extend(items.iter().map(MetadataItem::item));
    let mut order = Vec::new();
    crate::resize(&mut order, items.len(), 0).map_err(|_| ModelError::Limit)?;
    let mut plain = Vec::new();
    crate::resize(&mut plain, plain_bytes, 0).map_err(|_| ModelError::Limit)?;
    let plan = md::plan_uncompressed(
        &records,
        &mut order,
        &mut plain,
        LIMITS,
        md::Options {
            max_output_bytes,
            ..md::Options::default()
        },
    )?;
    let bytes = plan.report().wire_bytes;
    w.u32(u32::try_from(bytes).map_err(|_| ModelError::Limit)?)?;
    let start = w.0.len();
    crate::resize(&mut w.0, start + bytes, 0).map_err(|_| ModelError::Limit)?;
    plan.write(&mut w.0[start..])?;
    Ok(())
}

pub(super) fn get(r: &mut Reader<'_>) -> Result<Arc<[MetadataItem]>, ModelError> {
    let bytes = r.blob(LIMITS.max_coded_bytes)?;
    let md::Decoded::Present(metadata) = md::decode_uncompressed(bytes, LIMITS, md::Mode::Strict)?
    else {
        return Err(ModelError::Format);
    };
    let items = metadata.items();
    bound_retained(items.len(), metadata.body().len())?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(items.len())
        .map_err(|_| ModelError::Limit)?;
    for item in items {
        result.push(MetadataItem::from_item(item).map_err(|_| ModelError::Limit)?);
    }
    Ok(result.into())
}

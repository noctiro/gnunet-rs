use super::{Error, PreparedEntry};
use crate::{
    Content, Uri,
    content::{BLOCK_BYTES, BlockKey, FileEncoder, Layout},
    metadata,
};
use core::ops::RangeInclusive;

/// Maximum content size for the reference implementation's automatic inline
/// path. Parsing and explicit CHK verification use their own caller limits.
pub const MAX_INLINE_CONTENT_BYTES: usize = 65_536;

/// Size eligible for the reference implementation's automatic FULL_DATA path.
/// Producers additionally require a nonempty payload.
#[must_use]
pub fn inline_content_size(content: Content) -> Option<usize> {
    let size = usize::try_from(content.size).ok()?;
    (size <= MAX_INLINE_CONTENT_BYTES).then_some(size)
}

/// One unverified raw FULL_DATA item, including empty and non-binary values.
#[derive(Clone, Copy, Debug)]
pub struct InlineHint<'a> {
    /// Zero-based metadata record position in the supplied view.
    pub index: usize,
    /// Complete original item; no content or path trust is implied.
    pub item: metadata::Item<'a>,
}
/// Every FULL_DATA item in the supplied order; a semantic Set gives C logical order.
pub fn hints<'a>(
    items: impl IntoIterator<Item = metadata::Item<'a>>,
) -> impl Iterator<Item = InlineHint<'a>> {
    items.into_iter().enumerate().filter_map(|(index, item)| {
        (item.kind == metadata::GNUNET_FULL_DATA).then_some(InlineHint { index, item })
    })
}
/// Reusable caller scratch for actual complete CHK tree encoding.
pub struct InlineBuffers<'a> {
    /// Layout-required key slots; zero for a leaf-only file.
    pub keys: &'a mut [BlockKey],
    /// Reusable block and tag buffer, at most 32784 bytes.
    pub encoded: &'a mut [u8],
}
/// A bounded hint whose actual full encoding matched contextual Content.
/// Private fields prevent a raw metadata item or public DataSlice minting proof.
#[derive(Clone, Copy, Debug)]
pub struct VerifiedInline<'a> {
    bytes: &'a [u8],
    content: Content,
}
impl<'a> VerifiedInline<'a> {
    /// Verified exact plaintext, with no filesystem/durability claim.
    #[must_use]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
    /// Matched size, plaintext key and encrypted query.
    #[must_use]
    pub const fn content(self) -> Content {
        self.content
    }
    /// Canonical binary FULL_DATA item for an actual metadata plan. The caller
    /// still chooses metadata selection/compression and final directory layout.
    #[must_use]
    pub const fn item(self) -> metadata::Item<'a> {
        metadata::Item {
            kind: metadata::GNUNET_FULL_DATA,
            format: metadata::Format::Binary,
            data: self.bytes,
            plugin: Some(b"<gnunet>\0"),
            mime: None,
        }
    }
}

/// Metadata extents that use the same number of directory entry blocks as the
/// baseline. Sizes include the metadata header; the record prefix is derived
/// from the URI as in the directory builder.
pub fn inline_metadata_window(
    uri: Uri<'_>,
    baseline_metadata_bytes: usize,
) -> Result<RangeInclusive<usize>, Error> {
    let prefix = PreparedEntry::prefix_bytes(uri)?;
    metadata_window(prefix, baseline_metadata_bytes)
}

fn metadata_window(
    prefix: usize,
    baseline_metadata_bytes: usize,
) -> Result<RangeInclusive<usize>, Error> {
    let end = entry_last_offset(prefix, baseline_metadata_bytes)?;
    let in_block = end % BLOCK_BYTES;
    let start = baseline_metadata_bytes.saturating_sub(in_block);
    let capacity = (end + 1).saturating_add(BLOCK_BYTES - 1 - in_block);
    Ok(start..=capacity - prefix)
}

fn entry_last_offset(prefix: usize, metadata_bytes: usize) -> Result<usize, Error> {
    prefix
        .checked_add(metadata_bytes)
        .and_then(|extent| extent.checked_sub(1))
        .ok_or(Error::Overflow)
}

/// C builder's optional positive-size <=65536/no-extra-entry-block producer
/// heuristic, using actual baseline/augmented metadata wire lengths. This is
/// not a parser limit, file authentication or publication owner policy.
pub fn automatic_inline_fits(
    uri: Uri<'_>,
    hint: VerifiedInline<'_>,
    baseline_metadata_bytes: usize,
    augmented_metadata_bytes: usize,
) -> Result<bool, Error> {
    let content = inline_target(uri)?;
    if hint.content != content {
        return Err(Error::Authentication);
    }
    if !matches!(inline_content_size(content), Some(1..)) {
        return Ok(false);
    }
    let prefix = PreparedEntry::prefix_bytes(uri)?;
    entry_last_offset(prefix, augmented_metadata_bytes)?;
    Ok(metadata_window(prefix, baseline_metadata_bytes)?.contains(&augmented_metadata_bytes))
}
/// Encode every actual data/index block and compare the complete expected root.
/// max_encoded_work bounds ciphertext bytes over all nodes, not just file size.
/// Scratch/frontier may change on refusal; no VerifiedInline is returned.
pub fn verify_inline<'a>(
    hint: InlineHint<'a>,
    uri: Uri<'_>,
    buffers: InlineBuffers<'_>,
    max_encoded_work: u128,
) -> Result<VerifiedInline<'a>, Error> {
    let expected = inline_target(uri)?;
    if hint.item.kind != metadata::GNUNET_FULL_DATA {
        return Err(Error::Authentication);
    }
    verify_inline_payload(hint.item.data, expected, buffers, max_encoded_work)
}

/// Authenticate proposed plaintext for a resolved directory member before
/// constructing a FULL_DATA item. Uses the same CHK work limit as [`verify_inline`].
pub fn verify_inline_payload<'a>(
    bytes: &'a [u8],
    expected: Content,
    buffers: InlineBuffers<'_>,
    max_encoded_work: u128,
) -> Result<VerifiedInline<'a>, Error> {
    if usize::try_from(expected.size).ok() != Some(bytes.len()) {
        return Err(Error::Authentication);
    }
    let layout = Layout::new(expected.size);
    if layout.encoded_tree_bytes() > max_encoded_work {
        return Err(Error::Limit);
    }
    let mut encoder = FileEncoder::new(expected.size, buffers.keys).map_err(Error::Content)?;
    while let Some(node) = encoder.next() {
        if node.level() == 0 {
            let range = node.range();
            let start = usize::try_from(range.start).map_err(|_| Error::Overflow)?;
            let end = usize::try_from(range.end).map_err(|_| Error::Overflow)?;
            encoder
                .push_data(&bytes[start..end], buffers.encoded)
                .map_err(Error::Content)?;
        } else {
            encoder
                .emit_index(buffers.encoded)
                .map_err(Error::Content)?;
        }
    }
    if encoder.content() != Some(expected) {
        return Err(Error::Authentication);
    }
    Ok(VerifiedInline {
        bytes,
        content: expected,
    })
}

fn inline_target(uri: Uri<'_>) -> Result<Content, Error> {
    match uri {
        Uri::Content(value) => Ok(value),
        Uri::Location(value) => Ok(value.content()),
        Uri::Namespace(_) => Err(Error::Unresolved),
        Uri::Keywords(_) => Err(Error::Keyword),
    }
}

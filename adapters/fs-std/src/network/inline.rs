//! Actual authenticated blocks from one bounded optional inline hint.
use crate::{BlockSink, BlockSource, Buffers, Control, Error, Insert, Result};
use gnunet_fs::{
    Content,
    content::{EncodedNode, Layout, NodeRef},
    directory, metadata,
};
use std::{collections::HashMap, io};

/// File identity and an optional, untrusted FULL_DATA hint bound to it.
/// Metadata is inspected only when a caller elects to download the file.
#[derive(Clone, Copy, Debug)]
pub struct DownloadContent<'a> {
    content: Content,
    hint: Option<&'a [u8]>,
}
impl From<Content> for DownloadContent<'_> {
    fn from(content: Content) -> Self {
        Self {
            content,
            hint: None,
        }
    }
}
impl<'a> DownloadContent<'a> {
    /// Consider the first FULL_DATA item of the exact file size, within the
    /// native hint bound. The published CHK, not the metadata, authenticates it.
    #[must_use]
    pub fn from_metadata(
        content: Content,
        items: impl IntoIterator<Item = metadata::Item<'a>>,
    ) -> Self {
        let hint = directory::inline_content_size(content).and_then(|size| {
            directory::hints(items)
                .map(|hint| hint.item.data)
                .find(|data| data.len() == size)
        });
        Self { content, hint }
    }

    pub(super) fn with_hint(content: Content, hint: Option<&'a [u8]>) -> Self {
        Self {
            content,
            hint: hint.filter(|data| directory::inline_content_size(content) == Some(data.len())),
        }
    }

    /// Original content identity, including the file size.
    #[must_use]
    pub const fn content(self) -> Content {
        self.content
    }

    pub(super) const fn hint(self) -> Option<&'a [u8]> {
        self.hint
    }

    pub(super) fn retain_hint(self, available: usize) -> Result<Option<Vec<u8>>> {
        let Some(bytes) = self.hint.filter(|bytes| bytes.len() <= available) else {
            return Ok(None);
        };
        let mut copy = Vec::new();
        copy.try_reserve_exact(bytes.len())
            .map_err(|_| Error::Limit)?;
        copy.extend_from_slice(bytes);
        Ok(Some(copy))
    }
}

/// Encoded nodes from a checked inline hint or a verified local directory.
#[derive(Default)]
pub(crate) struct EncodedBlocks(HashMap<[u8; 64], Vec<u8>>);
impl EncodedBlocks {
    pub(super) fn bytes(&self, node: NodeRef) -> Result<&[u8]> {
        self.0
            .get(&node.key().query)
            .map(Vec::as_slice)
            .ok_or(Error::Corrupt)
    }
}
impl BlockSink for EncodedBlocks {
    fn insert_block(&mut self, node: EncodedNode<'_>) -> Result<Insert> {
        let key = node.block().key().query;
        if let Some(bytes) = self.0.get(&key) {
            if bytes != node.block().bytes() {
                return Err(Error::Corrupt);
            }
            return Ok(Insert::Existing(crate::Retention::Volatile));
        }
        self.0.try_reserve(1).map_err(|_| Error::Limit)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(node.block().bytes().len())
            .map_err(|_| Error::Limit)?;
        bytes.extend_from_slice(node.block().bytes());
        self.0.insert(key, bytes);
        Ok(Insert::Created(crate::Retention::Volatile))
    }
}
impl BlockSource for EncodedBlocks {
    fn read_block(&mut self, node: NodeRef, out: &mut [u8]) -> Result<usize> {
        let bytes = self.bytes(node)?;
        out.get_mut(..bytes.len())
            .ok_or(Error::Limit)?
            .copy_from_slice(bytes);
        Ok(bytes.len())
    }
}
pub(crate) fn prepare(
    buffers: &mut Buffers,
    input: DownloadContent<'_>,
    limits: crate::Limits,
    mut control: impl FnMut(crate::Progress) -> Control,
) -> Result<Option<EncodedBlocks>> {
    let Some(bytes) = input.hint() else {
        return Ok(None);
    };
    let content = input.content();
    if content.size > limits.max_file_bytes
        || Layout::new(content.size).encoded_tree_bytes() > limits.max_encoded_bytes
    {
        return Ok(None);
    }
    let mut blocks = EncodedBlocks::default();
    let encoded = buffers.publish(
        &mut io::Cursor::new(bytes),
        content.size,
        &mut blocks,
        limits,
        &mut control,
    )?;
    Ok((encoded.content == content).then_some(blocks))
}

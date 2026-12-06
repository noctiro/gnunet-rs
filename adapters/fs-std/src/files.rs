use crate::{BlockSink, BlockSource, Error, Insert, Result};
use gnunet_fs::{
    Content,
    content::{
        BLOCK_BYTES, BlockKey, EncodedNode, FileEncoder, FileReader, Layout, TAG_BYTES,
        VerifiedFile,
    },
};
use std::io::{Read, Write};

/// Open a caller-selected ordinary disk input through its actual native handle.
/// Unix opens nonblocking before refusing FIFOs; Windows refuses device paths,
/// alternate streams and non-file handles before reading content. Selected
/// filesystem symlinks resolve normally. Native filesystem I/O can still block.
pub fn open_input(path: impl AsRef<std::path::Path>) -> Result<std::fs::File> {
    Ok(crate::input::open(path.as_ref())?)
}

/// File operation limits, checked before growing frontier storage or reading.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum actual file length accepted by this host operation.
    pub max_file_bytes: u64,
    /// Maximum ciphertext bytes across all data/index blocks of this file.
    pub max_encoded_bytes: u128,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 256 * 1024 * 1024 * 1024,
            max_encoded_bytes: 512 * 1024 * 1024 * 1024,
        }
    }
}
/// Caller interruption decision, sampled between real block operations and
/// during quiet native lookup waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Continue the same operation.
    Continue,
    /// Return a cancelled outcome, without a completed-file receipt.
    Cancel,
}
/// Actual work performed so far; output may contain an authenticated prefix.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress {
    /// Actual plaintext file bytes processed.
    pub plaintext_bytes: u64,
    /// Actual data/index blocks processed.
    pub blocks: u64,
    /// Actual complete ciphertext bytes processed.
    pub encoded_bytes: u128,
}
/// Completed local import. This does not assert external network publication.
#[derive(Clone, Copy, Debug)]
pub struct Published {
    /// Actual encoded root and file length.
    pub content: Content,
    /// Completed encoding/storage work.
    pub progress: Progress,
    /// Newly stored immutable blocks.
    pub created_blocks: u64,
}
/// Completed authenticated read, independently of a caller writer's durability.
#[derive(Clone, Copy, Debug)]
pub struct ReadFile {
    /// Complete actual tree authentication receipt.
    pub verified: VerifiedFile,
    /// Completed retrieval/decryption/output work.
    pub progress: Progress,
    /// File-data synchronization and checked final naming completed when Some.
    /// The value separately reports native directory-barrier availability.
    /// Generic caller writers make no filesystem observation and return None.
    pub directory_sync: Option<crate::DirectorySync>,
}
/// Reusable host workspace. Allocate one block buffer and the required CHK
/// frontier on demand, then reuse them across blocks. Directory parsing owns
/// separate record and metadata scratch only when needed.
pub struct Buffers {
    pub(crate) keys: Vec<BlockKey>,
    pub(crate) block: Vec<u8>,
    pub(crate) record: Vec<u8>,
    pub(crate) metadata_plain: Vec<u8>,
}
impl Default for Buffers {
    fn default() -> Self {
        Self::new()
    }
}
impl Buffers {
    /// Create an empty workspace without allocating.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: Vec::new(),
            block: Vec::new(),
            record: Vec::new(),
            metadata_plain: Vec::new(),
        }
    }
    pub(crate) fn prepare(&mut self, size: u64, limits: Limits) -> Result<()> {
        self.reserve_layout(Self::checked_layout(size, limits)?)
    }

    #[cfg(feature = "network")]
    pub(crate) fn prepare_frontier(&mut self, size: u64, limits: Limits) -> Result<()> {
        self.reserve_frontier(Self::checked_layout(size, limits)?)
    }

    fn checked_layout(size: u64, limits: Limits) -> Result<Layout> {
        let layout = Layout::new(size);
        if size > limits.max_file_bytes || layout.encoded_tree_bytes() > limits.max_encoded_bytes {
            return Err(Error::Limit);
        }
        Ok(layout)
    }

    pub(crate) fn reserve_layout(&mut self, layout: Layout) -> Result<()> {
        self.reserve_frontier(layout)?;
        let bytes = layout.size().min(BLOCK_BYTES as u64) as usize + TAG_BYTES;
        let bytes = self.block.len().max(bytes);
        crate::resize(&mut self.block, bytes, 0)
    }

    fn reserve_frontier(&mut self, layout: Layout) -> Result<()> {
        let keys = self.keys.len().max(layout.required_keys());
        crate::resize(&mut self.keys, keys, BlockKey::default())
    }

    /// Stream exactly size bytes into real data/index blocks and retain each in
    /// the selected backend. A failure may leave independently useful blocks;
    /// a completed file root is returned only after all blocks and exact EOF.
    pub fn publish(
        &mut self,
        input: &mut impl Read,
        size: u64,
        sink: &mut impl BlockSink,
        limits: Limits,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<Published> {
        let mut created_blocks = 0;
        let (content, progress) = self.encode(input, size, limits, control, |encoded| {
            if matches!(sink.insert_block(encoded)?, Insert::Created(_)) {
                created_blocks += 1;
            }
            Ok(())
        })?;
        Ok(Published {
            content,
            progress,
            created_blocks,
        })
    }

    #[cfg(feature = "network")]
    pub(crate) fn measure(
        &mut self,
        input: &mut impl Read,
        size: u64,
        limits: Limits,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<(Content, Progress)> {
        self.encode(input, size, limits, control, |_| Ok(()))
    }

    fn encode(
        &mut self,
        input: &mut impl Read,
        size: u64,
        limits: Limits,
        mut control: impl FnMut(Progress) -> Control,
        mut emit: impl FnMut(EncodedNode<'_>) -> Result<()>,
    ) -> Result<(Content, Progress)> {
        self.prepare(size, limits)?;
        let mut encoder = FileEncoder::new(size, &mut self.keys)?;
        let mut progress = Progress::default();
        while let Some(node) = encoder.next() {
            if control(progress) == Control::Cancel {
                return Err(Error::Cancelled);
            }
            let encoded = if node.level() == 0 {
                let length = node.plaintext_bytes();
                input.read_exact(&mut self.block[..length])?;
                encoder.push_data_in_place(&mut self.block)?
            } else {
                encoder.emit_index(&mut self.block)?
            };
            let length = encoded.block().bytes().len();
            emit(encoded)?;
            progress.blocks += 1;
            progress.encoded_bytes += length as u128;
            if node.level() == 0 {
                progress.plaintext_bytes += node.plaintext_bytes() as u64;
            }
        }
        if control(progress) == Control::Cancel {
            return Err(Error::Cancelled);
        }
        let mut extra = [0];
        loop {
            match input.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Err(Error::SourceChanged),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok((encoder.content().ok_or(Error::Corrupt)?, progress))
    }
    /// Retrieve/authenticate each real block and write only authenticated file
    /// bytes. On failure/cancellation the writer owns its partial prefix; use an
    /// atomic output owner when incomplete files must remain unpublished.
    pub fn copy_to(
        &mut self,
        source: &mut impl BlockSource,
        content: Content,
        output: &mut impl Write,
        limits: Limits,
        mut control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        self.prepare(content.size, limits)?;
        let mut reader = FileReader::new(content, &mut self.keys)?;
        let mut progress = Progress::default();
        while let Some(request) = reader.next() {
            if control(progress) == Control::Cancel {
                return Err(Error::Cancelled);
            }
            let length = source.read_block(request, &mut self.block)?;
            let ciphertext = self.block.get_mut(..length).ok_or(Error::Corrupt)?;
            if let Some(chunk) = reader.open_next_in_place(ciphertext)? {
                output.write_all(chunk.bytes())?;
                progress.plaintext_bytes += chunk.bytes().len() as u64;
            }
            progress.blocks += 1;
            progress.encoded_bytes += length as u128;
        }
        Ok(ReadFile {
            directory_sync: None,
            verified: reader.completion().ok_or(Error::Corrupt)?,
            progress,
        })
    }
}

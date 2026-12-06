//! Verified reuse of the official sparse download-file layout.
use super::{
    Buffers, Control, Download, DownloadRequest, DownloadSink, Error, LocalNode, Lookup, Progress,
    ReadFile, controlled, inline::EncodedBlocks,
};
use crate::{BlockSink, BlockSource, directory::DirectoryContents};
use gnunet_fs::{
    Content,
    content::{BLOCK_BYTES, CHK_BYTES, FileEncoder, MAX_CHILDREN, Node, NodeRef, VerifiedChunk},
    directory::{self as dir, VerifiedDirectory, VerifiedEntry},
};
use gnunet_types::Error as ProtocolError;
use std::io::{self, SeekFrom};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
};

// The official downloader places plaintext index levels after the rounded
// data extent. Keep the C level-size recurrence and bound every coordinate.
fn offset(node: Node) -> Result<u64, ProtocolError> {
    if node.level() == 0 {
        return Ok(node.range().start);
    }
    let leaves = u128::from(node.layout().leaf_count());
    let mut start = leaves * BLOCK_BYTES as u128;
    let mut level_bytes = leaves * CHK_BYTES as u128;
    let mut ordinal = u128::from(node.first_leaf());
    for _ in 1..node.level() {
        start += level_bytes;
        level_bytes = level_bytes.div_ceil(MAX_CHILDREN as u128);
        ordinal /= MAX_CHILDREN as u128;
    }
    let start = start + ordinal * CHK_BYTES as u128;
    u64::try_from(start + node.plaintext_bytes() as u128).map_err(|_| ProtocolError::Overflow)?;
    u64::try_from(start).map_err(|_| ProtocolError::Overflow)
}

pub(crate) struct Blocks<'hint> {
    pub file: File,
    original_size: Option<u64>,
    inline: Option<&'hint mut EncodedBlocks>,
    verified_indices: Option<EncodedBlocks>,
    // An untouched existing input never becomes eligible for cancellation deletion.
    retained: bool,
}
impl<'hint> Blocks<'hint> {
    pub(crate) fn new(
        file: File,
        original_size: Option<u64>,
        inline: Option<&'hint mut EncodedBlocks>,
    ) -> Self {
        Self {
            file,
            original_size,
            inline,
            verified_indices: None,
            retained: original_size.is_none(),
        }
    }
    pub(crate) fn may_delete(&self) -> bool {
        self.retained
    }
    fn can_write(&self) -> bool {
        self.verified_indices.is_none() && (self.retained || self.original_size == Some(0))
    }
    async fn write(&mut self, start: u64, bytes: &[u8]) -> Result<(), Error> {
        self.file.seek(SeekFrom::Start(start)).await?;
        self.retained = true;
        self.file.write_all(bytes).await?;
        Ok(())
    }
    async fn original_node(
        &mut self,
        node: NodeRef,
        block: &mut [u8],
    ) -> Result<Option<usize>, Error> {
        let Some(original_size) = self.original_size else {
            return Ok(None);
        };
        let size = node.node().plaintext_bytes();
        let start = offset(node.node())?;
        if original_size
            < start
                .checked_add(size as u64)
                .ok_or(ProtocolError::Overflow)?
        {
            return Ok(None);
        }
        let plaintext = block.get_mut(..size).ok_or(ProtocolError::Capacity)?;
        self.file.seek(SeekFrom::Start(start)).await?;
        match self.file.read_exact(plaintext).await {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let Some(value) = node.reencode_in_place(block)? else {
            return Ok(None);
        };
        self.retained |= self.verified_indices.is_none();
        Ok(Some(value.bytes().len()))
    }
}
impl DownloadSink for Blocks<'_> {
    fn retains_nodes(&self) -> bool {
        true
    }
    async fn local_node(
        &mut self,
        node: NodeRef,
        block: &mut [u8],
    ) -> Result<Option<LocalNode>, Error> {
        if node.node().level() != 0
            && let Some(indices) = &mut self.verified_indices
        {
            return Ok(Some(LocalNode {
                length: indices.read_block(node, block)?,
                already_written: true,
            }));
        }
        if let Some(length) = self.original_node(node, block).await? {
            return Ok(Some(LocalNode {
                length,
                already_written: true,
            }));
        }
        if self.verified_indices.is_some() {
            return Err(crate::Error::SourceChanged.into());
        }
        self.inline
            .as_deref_mut()
            .map(|blocks| {
                Ok(LocalNode {
                    length: blocks.read_block(node, block)?,
                    already_written: false,
                })
            })
            .transpose()
    }
    async fn index(&mut self, node: NodeRef, plaintext: &[u8]) -> Result<(), Error> {
        if self.can_write() {
            self.write(offset(node.node())?, plaintext).await?;
        }
        Ok(())
    }
    async fn chunk(&mut self, chunk: VerifiedChunk<'_>, reused: bool) -> Result<(), Error> {
        if !reused {
            if !self.can_write() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "existing output has no authenticated download data",
                )
                .into());
            }
            self.write(chunk.range().start, chunk.bytes()).await?;
        }
        Ok(())
    }
    async fn finish(&mut self) -> Result<(), Error> {
        self.file.flush().await?;
        Ok(())
    }
}

pub(crate) struct Transfer {
    lookup: Lookup,
    content: Content,
}
pub(crate) struct Input<'inline> {
    pub request: DownloadRequest<Content>,
    pub inline: Option<&'inline mut EncodedBlocks>,
}
pub(crate) struct Completed {
    pub read: ReadFile,
    pub time: super::TimeLimit,
}
pub(crate) enum ExistingFence {
    Stable,
    Recheck,
}

/// The retained file owns writes and original-name settlement. A consumer
/// can require additional proof before that owner commits the output.
pub(crate) trait ReadOperation {
    type Proof;
    fn validate_content(&self, _content: Content) -> crate::Result<()> {
        Ok(())
    }
    async fn read(
        self,
        transfer: Transfer,
        buffers: &mut Buffers,
        output: &mut Blocks<'_>,
        control: &mut impl FnMut(Progress) -> Control,
        confirm: impl FnMut() -> crate::Result<ExistingFence>,
    ) -> crate::Result<(Completed, Self::Proof)>;
}

pub(crate) struct Raw;

impl ReadOperation for Raw {
    type Proof = ();

    async fn read(
        self,
        transfer: Transfer,
        buffers: &mut Buffers,
        output: &mut Blocks<'_>,
        control: &mut impl FnMut(Progress) -> Control,
        confirm: impl FnMut() -> crate::Result<ExistingFence>,
    ) -> crate::Result<(Completed, ())> {
        transfer
            .run(buffers, output, control, confirm)
            .await
            .map(|read| (read, ()))
    }
}

pub(crate) struct DirectoryRead<Visit> {
    pub limits: dir::Limits,
    pub visit: Visit,
}

impl<Visit> ReadOperation for DirectoryRead<Visit>
where
    Visit: FnMut(VerifiedEntry<'_>) -> crate::Result<()>,
{
    type Proof = VerifiedDirectory;

    fn validate_content(&self, content: Content) -> crate::Result<()> {
        if content.size > self.limits.max_extent {
            return Err(dir::Error::Limit.into());
        }
        Ok(())
    }

    async fn read(
        self,
        mut transfer: Transfer,
        buffers: &mut Buffers,
        output: &mut Blocks<'_>,
        control: &mut impl FnMut(Progress) -> Control,
        mut confirm: impl FnMut() -> crate::Result<ExistingFence>,
    ) -> crate::Result<(Completed, VerifiedDirectory)> {
        let mut indices = EncodedBlocks::default();
        // A completed output has already been truncated to plaintext. Rebuild
        // only its small encrypted index so it can be parsed locally again.
        let existing = transfer
            .reuse_complete(buffers, output, control, &mut confirm, Some(&mut indices))
            .await?
            .is_some();
        if existing {
            output.verified_indices = Some(indices);
        }
        let content = transfer.content;
        let mut download = Download::with_lookup(
            transfer.lookup,
            content,
            None,
            &mut buffers.keys,
            &mut buffers.block,
        )?;
        let directory = DirectoryContents::new(
            content,
            self.limits,
            &mut buffers.record,
            &mut buffers.metadata_plain,
            self.visit,
        )?;
        let mut sink = Indexed { output, directory };
        let read = download.run(&mut sink, control).await?;
        if existing && !matches!(confirm()?, ExistingFence::Stable) {
            return Err(crate::Error::SourceChanged);
        }
        Ok((
            Completed {
                read,
                time: download.lookup.finish(),
            },
            sink.directory.completion()?,
        ))
    }
}

struct Indexed<'output, 'inline, 'buffers, Visit> {
    output: &'output mut Blocks<'inline>,
    directory: DirectoryContents<'buffers, Visit>,
}

impl<Visit> DownloadSink for Indexed<'_, '_, '_, Visit>
where
    Visit: FnMut(VerifiedEntry<'_>) -> crate::Result<()>,
{
    fn retains_nodes(&self) -> bool {
        true
    }

    async fn local_node(
        &mut self,
        node: NodeRef,
        block: &mut [u8],
    ) -> Result<Option<LocalNode>, Error> {
        self.output.local_node(node, block).await
    }

    async fn index(&mut self, node: NodeRef, plaintext: &[u8]) -> Result<(), Error> {
        self.output.index(node, plaintext).await
    }

    async fn chunk(&mut self, chunk: VerifiedChunk<'_>, reused: bool) -> Result<(), Error> {
        self.directory.parse(&chunk)?;
        self.output.chunk(chunk, reused).await
    }

    async fn finish(&mut self) -> Result<(), Error> {
        self.directory.completion()?;
        self.output.finish().await
    }
}

impl Transfer {
    pub(crate) fn prepare(
        buffers: &mut Buffers,
        request: DownloadRequest<Content>,
    ) -> Result<Self, Error> {
        let DownloadRequest {
            source,
            input: content,
            options,
        } = request;
        buffers.prepare(content.size, options.limits)?;
        Ok(Self {
            lookup: Lookup::new(source, options)?,
            content,
        })
    }
    pub(crate) fn check(&mut self) -> Result<(), Error> {
        self.lookup.check()
    }
    async fn run(
        mut self,
        buffers: &mut Buffers,
        output: &mut Blocks<'_>,
        mut control: impl FnMut(Progress) -> Control,
        mut confirm: impl FnMut() -> crate::Result<ExistingFence>,
    ) -> crate::Result<Completed> {
        if let Some(read) = self
            .reuse_complete(buffers, output, &mut control, &mut confirm, None)
            .await?
        {
            return Ok(Completed {
                read,
                time: self.lookup.finish(),
            });
        }
        let mut transfer = Download::with_lookup(
            self.lookup,
            self.content,
            None,
            &mut buffers.keys,
            &mut buffers.block,
        )?;
        let read = transfer.run(output, &mut control).await?;
        Ok(Completed {
            read,
            time: transfer.lookup.finish(),
        })
    }

    async fn reuse_complete(
        &mut self,
        buffers: &mut Buffers,
        output: &mut Blocks<'_>,
        control: &mut impl FnMut(Progress) -> Control,
        confirm: &mut impl FnMut() -> crate::Result<ExistingFence>,
        mut indices: Option<&mut EncodedBlocks>,
    ) -> crate::Result<Option<ReadFile>> {
        if output.original_size != Some(self.content.size) {
            return Ok(None);
        }
        let result = buffers
            .existing_content(
                self.content,
                &mut output.file,
                &mut self.lookup,
                control,
                indices.as_deref_mut(),
            )
            .await?;
        let Some(read) = result else { return Ok(None) };
        if matches!(confirm()?, ExistingFence::Stable) {
            return Ok(Some(read));
        }
        if let Some(indices) = &mut indices {
            **indices = EncodedBlocks::default();
        }
        let read = buffers
            .existing_content(
                self.content,
                &mut output.file,
                &mut self.lookup,
                control,
                indices,
            )
            .await?
            .ok_or(crate::Error::SourceChanged)?;
        if !matches!(confirm()?, ExistingFence::Stable) {
            return Err(crate::Error::SourceChanged);
        }
        Ok(Some(read))
    }
}

impl Buffers {
    async fn existing_content(
        &mut self,
        content: Content,
        file: &mut File,
        lookup: &mut Lookup,
        control: &mut impl FnMut(Progress) -> Control,
        mut indices: Option<&mut EncodedBlocks>,
    ) -> Result<Option<ReadFile>, Error> {
        let mut encoder = FileEncoder::new(content.size, &mut self.keys)?;
        let mut progress = Progress::default();
        controlled(
            lookup.during(file.seek(SeekFrom::Start(0))),
            progress,
            control,
        )
        .await??;
        while let Some(node) = encoder.next() {
            lookup.during(std::future::ready(())).await?;
            if control(progress) == Control::Cancel {
                return Err(Error::Cancelled(progress));
            }
            let encoded = if node.level() == 0 {
                let plain = &mut self.block[..node.plaintext_bytes()];
                match controlled(lookup.during(file.read_exact(plain)), progress, control).await? {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                    Err(error) => return Err(error.into()),
                }
                progress.plaintext_bytes += plain.len() as u64;
                encoder.push_data_in_place(&mut self.block)?
            } else {
                encoder.emit_index(&mut self.block)?
            };
            if node.level() != 0
                && let Some(indices) = &mut indices
            {
                indices.insert_block(encoded)?;
            }
            progress.blocks += 1;
            progress.encoded_bytes += encoded.block().bytes().len() as u128;
        }
        Ok(encoder.verified(content).map(|verified| ReadFile {
            verified,
            progress,
            directory_sync: None,
        }))
    }
}

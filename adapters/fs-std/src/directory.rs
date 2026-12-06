use crate::{BlockSink, BlockSource, Buffers, Control, Error, Limits, Progress, Published, Result};
use gnunet_fs::{
    Content,
    content::{FileReader, VerifiedChunk},
    directory::{self as dir, GrowingSourceParser, Status, VerifiedDirectory, VerifiedEntry},
};
use gnunet_fs_codec::Inflate;

/// Shared local and native consumer of authenticated directory chunks.
pub(crate) struct DirectoryContents<'buffers, Visit> {
    parser: GrowingSourceParser<'buffers>,
    metadata: &'buffers mut Vec<u8>,
    inflater: Inflate,
    visit: Visit,
}
impl<'buffers, Visit> DirectoryContents<'buffers, Visit>
where
    Visit: FnMut(VerifiedEntry<'_>) -> Result<()>,
{
    pub(crate) fn new(
        content: Content,
        limits: dir::Limits,
        record: &'buffers mut Vec<u8>,
        metadata: &'buffers mut Vec<u8>,
        visit: Visit,
    ) -> Result<Self> {
        Ok(Self {
            parser: GrowingSourceParser::growing(content, record, limits)?,
            metadata,
            inflater: Inflate::new(),
            visit,
        })
    }

    pub(crate) fn parse(&mut self, chunk: &VerifiedChunk<'_>) -> Result<()> {
        let mut local = 0;
        loop {
            let progress = self
                .parser
                .feed(chunk, local, self.metadata, &mut self.inflater)?;
            local += progress.consumed;
            if let Some(entry) = progress.entry() {
                (self.visit)(entry)?;
            }
            match progress.status() {
                Status::Event(_) => {}
                Status::NeedMore { .. } | Status::Complete(_) => return Ok(()),
                Status::NeedRecord { required } => {
                    let required = *required;
                    self.parser
                        .grow_record(required)
                        .map_err(|_| Error::Limit)?;
                }
                Status::NeedPlain { required } => {
                    let required = *required;
                    crate::resize(self.metadata, required, 0)?;
                }
                Status::Partial(_) => return Err(Error::Corrupt),
            }
        }
    }

    pub(crate) fn completion(&self) -> Result<VerifiedDirectory> {
        self.parser.completion().ok_or(Error::Corrupt)
    }
}

struct DirectoryInput<'p, 's> {
    plan: &'p dir::BuildPlan<'s>,
    offset: u64,
}

impl std::io::Read for DirectoryInput<'_, '_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let length = self
            .plan
            .read_at(self.offset, output)
            .map_err(std::io::Error::other)?;
        self.offset += length as u64;
        Ok(length)
    }
}

impl Buffers {
    /// Encode/store a complete prepared directory using the same fixed block
    /// buffers as a file import, without a complete directory output allocation.
    pub fn publish_directory(
        &mut self,
        plan: &dir::BuildPlan<'_>,
        sink: &mut impl BlockSink,
        limits: Limits,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<Published> {
        let mut input = DirectoryInput { plan, offset: 0 };
        self.publish(&mut input, plan.report().wire_bytes, sink, limits, control)
    }

    #[cfg(feature = "network")]
    pub(crate) fn measure_directory(
        &mut self,
        plan: &dir::BuildPlan<'_>,
        limits: Limits,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<(Content, Progress)> {
        let mut input = DirectoryInput { plan, offset: 0 };
        self.measure(&mut input, plan.report().wire_bytes, limits, control)
    }
    /// Stream an authenticated directory and lend its actual parent-bound entry
    /// records to the owner. The callback can admit them to walk::Walk without
    /// collecting the whole directory or copying every entry's metadata.
    pub fn visit_directory(
        &mut self,
        source: &mut impl BlockSource,
        content: Content,
        limits: Limits,
        directory_limits: dir::Limits,
        visit: impl FnMut(VerifiedEntry<'_>) -> Result<()>,
    ) -> Result<VerifiedDirectory> {
        self.visit_directory_controlled(
            source,
            content,
            limits,
            directory_limits,
            |_| Control::Continue,
            visit,
        )
    }
    /// Directory streaming with cancellation sampled before each actual block
    /// request, including long metadata and padding with no entry callbacks.
    pub fn visit_directory_controlled(
        &mut self,
        source: &mut impl BlockSource,
        content: Content,
        limits: Limits,
        directory_limits: dir::Limits,
        mut control: impl FnMut(Progress) -> Control,
        visit: impl FnMut(VerifiedEntry<'_>) -> Result<()>,
    ) -> Result<VerifiedDirectory> {
        if content.size > directory_limits.max_extent {
            return Err(dir::Error::Limit.into());
        }
        self.prepare(content.size, limits)?;
        let mut contents = DirectoryContents::new(
            content,
            directory_limits,
            &mut self.record,
            &mut self.metadata_plain,
            visit,
        )?;
        let mut reader = FileReader::new(content, &mut self.keys)?;
        let mut work = Progress::default();
        while let Some(request) = reader.next() {
            if control(work) == Control::Cancel {
                return Err(Error::Cancelled);
            }
            let length = source.read_block(request, &mut self.block)?;
            let ciphertext = self.block.get_mut(..length).ok_or(Error::Corrupt)?;
            let opened = reader.open_next_in_place(ciphertext)?;
            work.blocks += 1;
            work.encoded_bytes += length as u128;
            if let Some(chunk) = opened {
                work.plaintext_bytes += chunk.bytes().len() as u64;
                contents.parse(&chunk)?;
            }
        }
        if reader.completion().is_none() {
            return Err(Error::Corrupt);
        }
        contents.completion()
    }
}

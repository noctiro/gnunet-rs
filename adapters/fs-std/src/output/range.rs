//! Absolute-coordinate selected output and cache-backed selected revalidation.
use super::{
    FileIdentity, FileTarget, ObservedFailure, OutputBinding, OutputDir, RevalidateFailure,
    RevalidateStage, RevalidationWork, StagedTarget, invalid_name,
    observed::{OutputObservation, check_download_commit},
    revalidation::{HeldOutput, stabilize},
};
use crate::network::{
    inline,
    range::{Completion, Destination, Options, RangeSink, ReadRange, Request, Selection},
};
use crate::{BlockSource, Buffers, Control, Error, Progress, Repository, Result};
use gnunet_fs::content::{RangeReader, VerifiedChunk};
use std::{fs::File, io};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

/// Actual selected authentication and output barriers, never a VerifiedFile.
#[derive(Clone, Debug)]
pub struct RevalidatedRange {
    /// Selected cache bytes were authenticated and compared at absolute offsets.
    pub read: ReadRange,
    /// Exact held final inode.
    pub identity: FileIdentity,
    /// Actual final parent whose naming barrier was refreshed.
    pub parent: FileIdentity,
    /// Source verification attempts, at most two. Only the final attempt establishes
    /// this result; progress remains per authenticated cache-read pass.
    pub source_attempts: u8,
}
/// Original refusal, actual phase and independently obtained selected receipt.
pub type RevalidateRangeFailure = RevalidateFailure<ReadRange>;

struct SparseWriter {
    file: tokio::fs::File,
    next_offset: Option<u64>,
}
impl RangeSink for SparseWriter {
    async fn chunk(
        &mut self,
        chunk: VerifiedChunk<'_>,
    ) -> std::result::Result<(), crate::network::Error> {
        let range = chunk.range();
        if self.next_offset.take() != Some(range.start) {
            self.file.seek(io::SeekFrom::Start(range.start)).await?;
        }
        self.file.write_all(chunk.bytes()).await?;
        self.next_offset = Some(range.end);
        Ok(())
    }
    async fn finish(&mut self) -> std::result::Result<(), crate::network::Error> {
        self.file.flush().await?;
        Ok(())
    }
}
impl OutputDir {
    /// Download an exact range at its absolute file coordinates into a private
    /// marked staging directory. The final sparse extent is the CHK file size;
    /// unselected bytes receive no authentication claim. Both directories remain
    /// held by descriptors. The same physical finalizer serves whole-file output.
    pub(crate) async fn download_range_observed<E>(
        &mut self,
        target: StagedTarget<'_>,
        request: crate::network::DownloadRequest<&Request<'_>, Options>,
        buffers: &mut Buffers,
        cache: Option<&mut Repository>,
        mut control: impl FnMut(Progress) -> Control,
        mut observer: impl for<'a> FnMut(OutputObservation<'a, ReadRange>) -> std::result::Result<(), E>,
    ) -> std::result::Result<ReadRange, Box<ObservedFailure<E, ReadRange>>> {
        let crate::network::DownloadRequest {
            source,
            input: request,
            options,
        } = request;
        let selection = request
            .select()
            .map_err(|_| ObservedFailure::operation(invalid_name()))?;
        let content = selection.content();
        let mut admission = options
            .admit(source)
            .map_err(Error::from)
            .map_err(ObservedFailure::operation)?;
        buffers
            .prepare(content.size, options.download.limits)
            .map_err(ObservedFailure::operation)?;
        let mut target = FileTarget::Staged(target)
            .parse()
            .and_then(|target| target.bind(self))
            .map_err(ObservedFailure::operation)?;
        admission
            .check()
            .map_err(Error::from)
            .map_err(ObservedFailure::operation)?;
        let pending = target.begin(content, &mut observer)?;
        let transfer = async {
            admission.check().map_err(Error::from)?;
            pending.set_sparse_extent()?;
            let mut sink = SparseWriter {
                file: pending.async_writer()?,
                next_offset: None,
            };
            let transfer = match selection.admit(admission) {
                Ok(admitted) => {
                    buffers
                        .download_range_admitted(admitted, &mut sink, cache, &mut control)
                        .await
                }
                Err(error) => Err(error),
            };
            // A cancelled/failed original chunk can still own native file
            // work. Drain that owner before sync, link or exact cleanup.
            drop(sink.file.into_std().await);
            transfer.map_err(Error::from)
        }
        .await;
        pending.finish(
            transfer,
            |time, progress| check_download_commit(time, progress, &mut control),
            &mut observer,
        )
    }

    /// Authenticate the original selection from actual cached encrypted blocks
    /// and compare each selected plaintext chunk with the held final file at its
    /// absolute offset. Never re-encode unselected sparse bytes or trust saved
    /// progress. Empty selection in a nonempty file retains EmptySelection and
    /// no authentication/flush receipt; physical barriers are separate facts.
    /// A ctime-only drift permits one fresh selected verification with all
    /// original identity, byte comparisons and barriers checked again.
    pub fn revalidate_range(
        &self,
        binding: OutputBinding<'_>,
        request: &Request<'_>,
        mut work: RevalidationWork<'_>,
        mut control: impl FnMut(Progress) -> Control,
    ) -> std::result::Result<RevalidatedRange, Box<RevalidateRangeFailure>> {
        let selection = request.select().map_err(|_| {
            Box::new(RevalidateFailure {
                stage: RevalidateStage::Unopened,
                identity: None,
                receipt: None,
                operation: invalid_name(),
                previous: None,
                fence: None,
            })
        })?;
        let (mut verified, attempts) =
            stabilize(|| self.revalidate_range_once(binding, selection, &mut work, &mut control))?;
        verified.source_attempts = attempts;
        Ok(verified)
    }
    fn revalidate_range_once(
        &self,
        binding: OutputBinding<'_>,
        selection: Selection<'_>,
        work: &mut RevalidationWork<'_>,
        control: &mut impl FnMut(Progress) -> Control,
    ) -> std::result::Result<RevalidatedRange, Box<RevalidateRangeFailure>> {
        let content = selection.content();
        let mut stage = RevalidateStage::Unopened;
        let mut identity = None;
        let mut receipt = None;
        let mut fence = None;
        let result = (|| -> Result<RevalidatedRange> {
            work.buffers.prepare(content.size, work.limits)?;
            if control(Progress::default()) == Control::Cancel {
                return Err(Error::Cancelled);
            }
            let output = HeldOutput::open(self, binding, content.size, &mut identity)?;
            stage = RevalidateStage::Opened;
            let mut blocks = if selection.needs_authentication() {
                inline::prepare(work.buffers, selection.input(), work.limits, |_| {
                    control(Progress::default())
                })?
            } else {
                None
            };
            let source: &mut dyn BlockSource = match &mut blocks {
                Some(blocks) => blocks,
                None => &mut *work.cache,
            };
            let read = compare_selection(output.file(), work.buffers, source, selection, control)?;
            receipt = Some(read.clone());
            // EmptySelection establishes no authenticated content, even though
            // its actual held inode and physical naming barriers can be checked.
            if matches!(read.completion, Completion::Verified(_)) {
                stage = RevalidateStage::Verified;
            }
            let directory_sync =
                output.sync(&content, &mut fence, || control(read.authenticated))?;
            Ok(RevalidatedRange {
                read: ReadRange {
                    directory_sync: Some(directory_sync),
                    ..read
                },
                identity: output.identity(),
                parent: output.parent_identity(),
                source_attempts: 1,
            })
        })();
        result.map_err(|operation| {
            Box::new(RevalidateFailure {
                stage,
                identity,
                receipt,
                operation,
                previous: None,
                fence,
            })
        })
    }
}

fn compare_selection(
    file: &File,
    buffers: &mut Buffers,
    source: &mut dyn BlockSource,
    selection: Selection<'_>,
    control: &mut impl FnMut(Progress) -> Control,
) -> Result<ReadRange> {
    let file = gnunet_native::filesystem::FileReader::from_file(file)?;
    let mut progress = Progress::default();
    let mut delivered_bytes = 0;
    let mut delivered_chunks = 0;
    let content = selection.content();
    let range = selection.range();
    let completion = if !selection.needs_authentication() {
        Completion::EmptySelection
    } else {
        let mut reader = RangeReader::new(content, range.clone(), &mut buffers.keys)?;
        let mut comparison = [0; 8192];
        while let Some(request) = reader.next() {
            if control(progress) == Control::Cancel {
                return Err(Error::Cancelled);
            }
            let length = source.read_block(request, &mut buffers.block)?;
            let ciphertext = buffers.block.get_mut(..length).ok_or(Error::Corrupt)?;
            let chunk = reader.open_next_in_place(ciphertext)?;
            progress.blocks += 1;
            progress.encoded_bytes += length as u128;
            if let Some(chunk) = chunk {
                progress.plaintext_bytes += chunk.bytes().len() as u64;
                let mut position = chunk.range().start;
                for expected in chunk.bytes().chunks(comparison.len()) {
                    let observed = &mut comparison[..expected.len()];
                    file.read_exact_at(observed, position)?;
                    if observed != expected {
                        return Err(Error::SourceChanged);
                    }
                    position += expected.len() as u64;
                }
                delivered_bytes += chunk.bytes().len() as u64;
                delivered_chunks += 1;
            }
        }
        Completion::Verified(reader.completion().ok_or(Error::Corrupt)?)
    };
    Ok(ReadRange {
        directory_sync: None,
        content,
        selection: range,
        completion,
        destination: match completion {
            Completion::Verified(_) => Destination::ExistingFileCompared,
            Completion::EmptySelection => Destination::Untouched,
        },
        authenticated: progress,
        delivered_bytes,
        delivered_chunks,
    })
}

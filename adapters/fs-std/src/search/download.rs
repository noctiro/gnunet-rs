//! Native downloads bound to the original accepted search result.

use super::{Error, MetadataItem, ResultId, Session, reserve};
use crate::{
    Buffers, Control, OutputDir, Progress, ReadFile, Repository, ipc,
    network::{
        self, DownloadContent, DownloadOptions, DownloadRequest, FetchTarget, range,
        tree_download::{
            DownloadedTree, TreeDownloadFailure, TreeDownloadLimits, TreeDownloadOptions,
            TreeDownloadProgress,
        },
    },
    time_limit::native_deadline_at,
};
use gnunet_fs::{Content, Location};
use gnunet_types::Error as ProtocolError;
use std::{
    ops::Range,
    path::Path,
    sync::{Arc, Weak},
};
use tokio::{io::AsyncWrite, time::Instant};

/// One download admitted against a visible search result. Its original endpoint,
/// transfer policy and metadata survive ordinary search cancellation or drop.
/// The ticket (or the future consuming it) exclusively holds the result's slot.
#[must_use = "drive the download or drop it to release the result's slot"]
pub struct Download {
    result: ResultId,
    attachment: Weak<()>,
    _activity: Arc<()>,
    target: FetchTarget,
    metadata: Vec<MetadataItem>,
    source: ipc::EndpointSource,
    transfer: DownloadOptions,
}

impl Download {
    /// Original result, even after the search detaches.
    #[must_use]
    pub const fn result(&self) -> ResultId {
        self.result
    }

    /// Whether the original search still owns this association.
    #[must_use]
    pub fn is_attached(&self) -> bool {
        self.attachment.strong_count() != 0
    }

    /// Exact root and advertised size selected by the search.
    #[must_use]
    pub const fn content(&self) -> Content {
        self.target.content()
    }

    /// Original signed placement, when the result was a LOC URI.
    #[must_use]
    pub const fn location(&self) -> Option<Location> {
        self.target.location()
    }

    /// Metadata as it stood at admission. These records do not authorize paths.
    #[must_use]
    pub fn metadata(&self) -> &[MetadataItem] {
        &self.metadata
    }

    /// Stream an authenticated whole file to the caller's writer.
    pub async fn write_to(
        self,
        buffers: &mut Buffers,
        output: &mut (impl AsyncWrite + Unpin),
        cache: Option<&mut Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile, network::Error> {
        let input = input(self.target, &self.metadata);
        buffers
            .download(
                DownloadRequest::new(self.source, input, self.transfer),
                output,
                cache,
                control,
            )
            .await
    }

    /// Authenticate just the selected bytes and deliver them at their real offsets.
    /// `native_deadline` can only shorten the admission's original allowance.
    pub async fn write_range_to(
        self,
        buffers: &mut Buffers,
        selection: Range<u64>,
        sink: &mut impl range::RangeSink,
        cache: Option<&mut Repository>,
        native_deadline: Instant,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<range::ReadRange, range::Failure> {
        let input = input(self.target, &self.metadata);
        buffers
            .download_range_to(
                DownloadRequest::new(
                    self.source,
                    &range::Request::new(input, selection),
                    range::Options {
                        download: self.transfer,
                        native_deadline,
                    },
                ),
                sink,
                cache,
                control,
            )
            .await
    }

    /// Download to an explicitly named, anchored path via the atomic file owner.
    pub async fn write_file(
        self,
        output: &mut OutputDir,
        relative: impl AsRef<Path>,
        buffers: &mut Buffers,
        cache: Option<&mut Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> crate::Result<ReadFile> {
        let input = input(self.target, &self.metadata);
        output
            .download_file(
                relative,
                DownloadRequest::new(self.source, input, self.transfer),
                buffers,
                cache,
                control,
            )
            .await
    }

    /// Treat the selected content as a directory root and extract its verified
    /// members under the named path. Search metadata does not select the path.
    pub async fn write_tree(
        self,
        output: &mut OutputDir,
        relative: impl AsRef<Path>,
        buffers: &mut Buffers,
        cache: Option<&mut Repository>,
        limits: TreeDownloadLimits,
        control: impl FnMut(TreeDownloadProgress) -> Control,
    ) -> Result<DownloadedTree, Box<TreeDownloadFailure>> {
        let input = input(self.target, &self.metadata);
        output
            .download_tree(
                relative,
                DownloadRequest::new(
                    self.source,
                    input,
                    TreeDownloadOptions {
                        transfer: self.transfer,
                        limits,
                    },
                ),
                buffers,
                cache,
                control,
            )
            .await
    }
}

fn input<'a>(target: FetchTarget, metadata: &'a [MetadataItem]) -> DownloadContent<'a> {
    DownloadContent::from_metadata(target.content(), metadata.iter().map(MetadataItem::item))
}

impl<const KNOWN: usize> Session<'_, KNOWN> {
    /// Select a visible CHK or signed LOC from this session for one download.
    /// The caller chooses transfer anonymity, local-only policy, limits and
    /// deadline. Placement must agree with the result. If this result still
    /// owns a probe, request its retirement and return `WouldBlock` until that
    /// run settles; the original observation remains available.
    pub fn begin_download(
        &mut self,
        result: ResultId,
        mut transfer: DownloadOptions,
    ) -> Result<Download, Error> {
        let admitted_at = Instant::now();
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        self.check_time()?;
        let record = self.result(result).ok_or(ProtocolError::Stale)?;
        if !record.visible() {
            return Err(ProtocolError::NotReady.into());
        }
        if record.download_active() {
            return Err(ProtocolError::Conflict.into());
        }
        let target = record.transfer_target().ok_or(ProtocolError::Unsupported)?;
        let peer = target.peer();
        if transfer.target != [0; 32] && transfer.target != peer {
            return Err(ProtocolError::InvalidInput.into());
        }
        transfer.target = peer;
        transfer.validate()?;
        transfer.native_deadline = native_deadline_at(
            admitted_at,
            self.last_now.ok_or(ProtocolError::NotReady)?,
            transfer.deadline,
            transfer.native_deadline,
        )?;

        self.retire_probe(result)?;
        let mut metadata = Vec::new();
        let record = self.result(result).ok_or(ProtocolError::Stale)?;
        reserve(&mut metadata, record.metadata().len())?;
        for entry in record.metadata() {
            metadata.push(MetadataItem::from_item(entry.item())?);
        }
        let source = self.result_source()?;
        if self.last_now.is_some_and(|now| now >= transfer.deadline)
            || transfer
                .native_deadline
                .is_some_and(|hard| Instant::now() >= hard)
        {
            return Err(ProtocolError::Deadline.into());
        }

        let activity = Arc::new(());
        let attachment = Arc::downgrade(self.attachment.get_or_insert_with(|| Arc::new(())));
        self.results[result.index()].download = Arc::downgrade(&activity);
        Ok(Download {
            result,
            attachment,
            _activity: activity,
            target,
            metadata,
            source,
            transfer,
        })
    }
}

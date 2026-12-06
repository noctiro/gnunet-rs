//! Recursive native retrieval over authenticated directory membership.
pub(crate) mod driver;
pub(crate) mod indexed;
pub(crate) mod namespace;
mod one_shot;
mod parallel;
pub(crate) mod paths;
mod suggested_name;
use super::{DownloadContent, DownloadOptions, DownloadRequest};
use crate::{Buffers, Control, Error, IncompleteOutput, OutputDir, Repository};
use gnunet_fs::directory::{self as dir, walk};
pub use indexed::IndexedDestination;
use std::{
    fmt,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

/// Transfer policy and bounds for a complete native directory extraction.
#[derive(Clone, Copy, Debug)]
pub struct TreeDownloadOptions {
    /// One original endpoint-clock deadline and file retrieval policy.
    pub transfer: DownloadOptions,
    /// Traversal and resource policy, independent of transfer admission.
    pub limits: TreeDownloadLimits,
}
impl TreeDownloadOptions {
    /// Bounded extraction with no overwrite, no symlink traversal and no cycle.
    #[must_use]
    pub fn new(transfer: DownloadOptions) -> Self {
        Self {
            transfer,
            limits: TreeDownloadLimits::default(),
        }
    }
}

/// Bounds for each path in a native directory tree, including distinct paths
/// containing the same CHK.
#[derive(Clone, Copy, Debug)]
pub struct TreeDownloadLimits {
    /// Maximum active files for immediate extraction without a shared repository.
    /// All native file connections also share the transfer's request allowance.
    pub file_parallelism: NonZeroU32,
    /// Per-directory strict parser and metadata bounds.
    pub directory: dir::Limits,
    /// Root is depth zero.
    pub max_depth: usize,
    /// All parent entry records, excluding the root.
    pub max_entries: usize,
    /// Scheduled file and directory bytes across all paths.
    pub max_total_bytes: u128,
    /// Sum of retained root-relative path bytes, with shared ownership.
    pub max_path_bytes: usize,
    /// Arena for exact unresolved namespace identifiers.
    pub max_namespace_bytes: usize,
    /// An optional hint above this bound is ignored in favor of native retrieval.
    pub max_inline_bytes: usize,
    /// Total admitted hint bytes. Later hints outside this budget are ignored.
    pub max_total_inline_bytes: usize,
    /// Actual namespace search graph, retained result and metadata bounds.
    /// Managed searches accept 1–64 queries and require a nonzero result limit.
    pub namespace: crate::search::Limits,
}

impl TreeDownloadLimits {
    fn walk(self) -> Result<walk::Limits, Error> {
        let mut limits = walk::Limits {
            max_depth: self.max_depth,
            max_entries: self.max_entries,
            max_total_bytes: self.max_total_bytes,
            shared: walk::SharedPolicy::VisitAgain,
            cycles: walk::CyclePolicy::Reject,
            ..walk::Limits::default()
        };
        limits.max_queued = limits.max_tasks().map_err(|_| Error::Limit)?;
        Ok(limits)
    }
}

impl Default for TreeDownloadLimits {
    fn default() -> Self {
        let walk = walk::Limits::default();
        Self {
            file_parallelism: NonZeroU32::MIN,
            directory: dir::Limits::default(),
            max_depth: walk.max_depth,
            max_entries: walk.max_entries,
            max_total_bytes: walk.max_total_bytes,
            max_path_bytes: 16 * 1024 * 1024,
            max_namespace_bytes: 1024 * 1024,
            max_inline_bytes: gnunet_fs::directory::MAX_INLINE_CONTENT_BYTES,
            max_total_inline_bytes: 16 * 1024 * 1024,
            namespace: crate::search::Limits::default(),
        }
    }
}

/// Known completed output, independent of any currently active transfer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TreeDownloadProgress {
    /// The new root directory was created and its naming barriers synced.
    pub root_created: bool,
    /// New directories whose naming barriers completed, including the root.
    pub directories_created: usize,
    /// Fully authenticated and strictly parsed directory objects.
    pub directories_verified: usize,
    /// Fully authenticated files known durably linked into their exact paths.
    pub files_committed: usize,
    /// Plaintext bytes in those committed files; directory wire bytes excluded.
    pub file_bytes: u128,
}
/// Every original path task finished, and the anchored output directory synced.
#[derive(Clone, Copy, Debug)]
pub struct DownloadedTree {
    /// Known output progress.
    pub progress: TreeDownloadProgress,
    /// Source-bound directory ownership and scheduled-byte accounting.
    pub walk: walk::Summary,
}
/// An independently failed file that was already active when extraction stopped.
#[derive(Debug)]
pub struct TreeFileFailure {
    /// Caller-relative path of this file.
    pub path: PathBuf,
    /// Actual transfer or cleanup failure.
    pub cause: Error,
}
/// Original failure plus known output prefix. Extraction is not a transaction:
/// completed files stay useful, and the failing name can exist after a naming
/// barrier fails. Inspect the original cause before reconciling that path.
#[derive(Debug)]
pub struct TreeDownloadFailure {
    /// Caller-relative original destination of the failed object.
    pub path: PathBuf,
    /// Only known successful output barriers are counted.
    pub progress: TreeDownloadProgress,
    /// Current walk history, absent when setup failed before admission.
    pub walk: Option<walk::Summary>,
    /// Actual original network, authentication, path, resource or storage error.
    pub cause: Error,
    /// Original cancellation, deadline or clock refusal from a control checkpoint.
    /// The operation cause still retains its own progress and cleanup/commit facts.
    pub interruption: Option<Error>,
    /// Independent physical retirement failure from an original namespace lookup.
    pub namespace_cleanup: Option<crate::search::Error>,
    /// Independent failures observed while draining other originally active files.
    pub file_failures: Vec<TreeFileFailure>,
}
impl fmt::Display for TreeDownloadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = &self.interruption {
            write!(f, "{error}; ")?;
        }
        write!(f, "FS tree output {:?}: {}", self.path, self.cause)?;
        for failure in &self.file_failures {
            write!(f, "; {:?}: {}", failure.path, failure.cause)?;
        }
        Ok(())
    }
}
impl std::error::Error for TreeDownloadFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

impl OutputDir {
    /// Extract an explicitly selected directory root through real FS queries.
    /// Every child comes from a strict authenticated parent entry. Existing
    /// targets, unsafe names, ancestor cycles and conflicting paths are refused;
    /// missing names use stable parent entry offsets. Native byte names survive.
    ///
    /// Verified inline hints need no service retrieval. Wrong hints fall back to
    /// the actual service. SKS entries use the existing authenticated namespace
    /// search; first observed CHK/LOC is the explicit selection policy. One
    /// deadline covers the entire tree, including lookup updates and output.
    /// Cancellation/drop leaves previously committed outputs in place, removes
    /// active file temporaries and closes their original native MQs.
    pub async fn download_tree<'hint>(
        &mut self,
        relative: impl AsRef<Path>,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>, TreeDownloadOptions>,
        buffers: &mut Buffers,
        cache: Option<&mut Repository>,
        control: impl FnMut(TreeDownloadProgress) -> Control,
    ) -> std::result::Result<DownloadedTree, Box<TreeDownloadFailure>> {
        let relative = relative.as_ref();
        Self::download_tree_with(
            one_shot::Target::new(self, relative, one_shot::Mode::Fresh(cache)),
            request,
            buffers,
            control,
        )
        .await
    }

    /// Extract an official directory tree and resume files at their verified
    /// names under an existing output root or a newly created one. Directory
    /// membership is authenticated anew. Completed siblings remain in place.
    pub async fn download_tree_resumable<'hint>(
        &mut self,
        relative: impl AsRef<Path>,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>, TreeDownloadOptions>,
        buffers: &mut Buffers,
        incomplete: IncompleteOutput,
        control: impl FnMut(TreeDownloadProgress) -> Control,
    ) -> std::result::Result<DownloadedTree, Box<TreeDownloadFailure>> {
        let relative = relative.as_ref();
        Self::download_tree_with(
            one_shot::Target::new(self, relative, one_shot::Mode::Resume(incomplete)),
            request,
            buffers,
            control,
        )
        .await
    }

    /// Retain the original GNUnet directory files while extracting their members.
    ///
    /// The checked destination selects both the root index and the extraction
    /// directory. Each index is authenticated and parsed before its children
    /// run. Completed indices and siblings remain available on interruption;
    /// the retention policy also applies to active index transfers.
    ///
    /// # Errors
    ///
    /// Reports the original failing output path and the completed prefix on
    /// storage, transfer, authentication, path, resource or cancellation errors.
    pub async fn download_tree_indexed_resumable<'hint>(
        destination: &IndexedDestination<'_>,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>, TreeDownloadOptions>,
        buffers: &mut Buffers,
        incomplete: IncompleteOutput,
        control: impl FnMut(TreeDownloadProgress) -> Control,
    ) -> std::result::Result<DownloadedTree, Box<TreeDownloadFailure>> {
        let mut parent = destination.open_parent().map_err(|cause| {
            Box::new(TreeDownloadFailure {
                path: destination.output_path(),
                progress: TreeDownloadProgress::default(),
                walk: None,
                cause,
                interruption: None,
                namespace_cleanup: None,
                file_failures: Vec::new(),
            })
        })?;
        Self::download_tree_with(
            one_shot::Target::new(
                &mut parent,
                &destination.root,
                one_shot::Mode::Indexed {
                    policy: incomplete,
                    index: destination.index.clone(),
                },
            ),
            request,
            buffers,
            control,
        )
        .await
    }

    async fn download_tree_with<'hint>(
        mut target: one_shot::Target<'_>,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>, TreeDownloadOptions>,
        buffers: &mut Buffers,
        control: impl FnMut(TreeDownloadProgress) -> Control,
    ) -> std::result::Result<DownloadedTree, Box<TreeDownloadFailure>> {
        driver::run(&mut target, request, buffers, control)
            .await
            .map_err(|failure| {
                Box::new(TreeDownloadFailure {
                    path: failure.path,
                    progress: failure.progress,
                    walk: failure.walk,
                    cause: failure.cause,
                    interruption: failure.interruption,
                    namespace_cleanup: failure.namespace_cleanup,
                    file_failures: failure.file_failures,
                })
            })
    }
}

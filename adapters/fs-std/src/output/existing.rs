//! Complete plaintext revalidation with genuine core reader receipts.
use super::{
    FileIdentity, OutputBinding, OutputDir, RevalidateFailure, RevalidateStage, RevalidationWork,
    revalidation::{HeldOutput, stabilize},
};
use crate::{Control, Error, Progress, ReadFile, Result};
use gnunet_fs::Content;
use std::io;

/// Complete plaintext, path identity and refreshed naming/durability barriers.
#[derive(Clone, Copy, Debug)]
pub struct RevalidatedFile {
    /// Genuine core FileReader authentication receipt.
    pub read: ReadFile,
    /// Exact verified final file identity.
    pub identity: FileIdentity,
    /// Actual anchored parent whose naming barrier was refreshed.
    pub parent: FileIdentity,
    /// Source verification attempts, at most two. The receipt belongs exclusively
    /// to the final successful attempt; progress remains per encoding/read pass.
    pub source_attempts: u8,
}
impl OutputDir {
    /// Fully re-read an existing final name through its original regular FD,
    /// encode exact plaintext into the private cache, compare all Content fields
    /// and run the real FileReader to obtain a genuine VerifiedFile receipt.
    /// Original FD/path stamps and parent identity are checked around this work;
    /// size/mtime or cached byte counts alone never certify output. The binding
    /// includes the original parent when it was recorded.
    ///
    /// File and parent fsync refresh uncertain barriers. Any failure preserves
    /// its actual receipt and original typed error, including CommitUnknown.
    /// A ctime-only drift permits one fresh complete verification; every stamp
    /// and barrier is checked again. Other changes/cancellation are not retried.
    pub fn revalidate_file(
        &self,
        binding: OutputBinding<'_>,
        expected: Content,
        mut work: RevalidationWork<'_>,
        mut control: impl FnMut(Progress) -> Control,
    ) -> std::result::Result<RevalidatedFile, Box<RevalidateFailure>> {
        let (mut verified, attempts) =
            stabilize(|| self.revalidate_file_once(binding, expected, &mut work, &mut control))?;
        verified.source_attempts = attempts;
        Ok(verified)
    }
    fn revalidate_file_once(
        &self,
        binding: OutputBinding<'_>,
        expected: Content,
        work: &mut RevalidationWork<'_>,
        control: &mut impl FnMut(Progress) -> Control,
    ) -> std::result::Result<RevalidatedFile, Box<RevalidateFailure>> {
        let mut stage = RevalidateStage::Unopened;
        let mut identity = None;
        let mut receipt = None;
        let mut fence = None;
        let result = (|| -> Result<RevalidatedFile> {
            let mut output = HeldOutput::open(self, binding, expected.size, &mut identity)?;
            stage = RevalidateStage::Opened;
            let encoded = work.buffers.publish(
                output.file_mut(),
                expected.size,
                work.cache,
                work.limits,
                &mut *control,
            )?;
            stage = RevalidateStage::Encoded;
            if encoded.content != expected {
                return Err(Error::SourceChanged);
            }
            output.check_file("source-after-encoding", &mut fence)?;
            let read = work.buffers.copy_to(
                work.cache,
                expected,
                &mut io::sink(),
                work.limits,
                &mut *control,
            )?;
            receipt = Some(read);
            stage = RevalidateStage::Verified;
            let directory_sync = output.sync(&expected, &mut fence, || control(read.progress))?;
            Ok(RevalidatedFile {
                read: ReadFile {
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

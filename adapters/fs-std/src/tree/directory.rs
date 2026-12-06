use super::{TreeError, TreeLimits, frame::Entry};
use gnunet_fs::{Location, directory as dir, metadata as md};
use gnunet_types::Error as ProtocolError;

/// Recycled by the postorder walker, one directory at a time.
#[derive(Default)]
pub(crate) struct DirectoryWorkspace {
    prefixes: Vec<u8>,
    placements: Vec<dir::Placement>,
}
impl DirectoryWorkspace {
    pub(crate) fn prepare<'a>(
        &'a mut self,
        entries: &'a [Entry],
        root_metadata: md::Wire<'a>,
        limits: TreeLimits,
        locations: &[(usize, Location)],
    ) -> Result<DirectoryPlan<'a>, TreeError> {
        let bytes = entries.iter().try_fold(0usize, |total, entry| {
            let size = dir::PreparedEntry::prefix_bytes(entry.target(locations)?)?;
            if size > entry.record_bound {
                return Err(dir::Error::Capacity.into());
            }
            total
                .checked_add(size)
                .ok_or_else(|| TreeError::from(ProtocolError::Overflow))
        })?;
        crate::resize(&mut self.prefixes, bytes, 0).map_err(|_| ProtocolError::Capacity)?;
        crate::resize(
            &mut self.placements,
            entries.len(),
            dir::Placement::default(),
        )
        .map_err(|_| ProtocolError::Capacity)?;
        let mut prefixes = self.prefixes.as_mut_slice();
        let mut prepared = Vec::new();
        prepared
            .try_reserve_exact(entries.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for entry in entries {
            let target = entry.target(locations)?;
            let width = dir::PreparedEntry::prefix_bytes(target)?;
            #[cfg(feature = "extraction")]
            if entry.metadata.archive_pending() {
                return Err(ProtocolError::NotReady.into());
            }
            let metadata = dir::PreparedMetadata::from_wire(entry.metadata.checked().wire())?;
            if metadata.bytes().len() > entry.record_bound - width {
                return Err(dir::Error::Capacity.into());
            }
            let prefix = prefixes
                .split_off_mut(..width)
                .ok_or(ProtocolError::Capacity)?;
            prepared.push(dir::PreparedEntry::prepare(target, metadata, prefix)?);
        }
        let root = dir::PreparedMetadata::from_wire(root_metadata)?;
        Ok(DirectoryPlan {
            root,
            entries: prepared,
            placements: &mut self.placements,
            options: dir::BuildOptions {
                max_output_bytes: limits.max_directory_extent,
                max_source_entries: limits.max_children,
                max_entries: limits.max_children,
                max_trials: limits.max_children,
                inclusion: dir::Inclusion::Full,
                allow_partial_metadata: false,
            },
        })
    }
}

/// Checked records that borrow the active workspace and the original metadata.
pub(crate) struct DirectoryPlan<'a> {
    root: dir::PreparedMetadata<'a>,
    entries: Vec<dir::PreparedEntry<'a>>,
    placements: &'a mut [dir::Placement],
    options: dir::BuildOptions,
}
impl DirectoryPlan<'_> {
    pub(crate) fn plan(&mut self) -> Result<dir::BuildPlan<'_>, TreeError> {
        dir::plan(self.root, &self.entries, self.placements, self.options).map_err(Into::into)
    }
}

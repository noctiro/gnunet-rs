//! Read-only reachability checks before acquiring any writable catalog state.
use super::{Error, identity, overlap};
use crate::auto_share::{ScanError, ScanLimits, catalog::MAX_IMAGE};
use gnunet_native::filesystem::{
    Directory, Entries, EntryInfo, FileIdentity, FileInfo, file_info, require_comparable_identity,
};

pub(super) fn check_new(
    source: &Directory,
    state_parent: FileIdentity,
    limits: ScanLimits,
) -> Result<(), Error> {
    check(source, &[state_parent], Budget::source(limits))
}

pub(super) fn check_existing(
    source: &Directory,
    state_parent: FileIdentity,
    state: &Directory,
    limits: ScanLimits,
) -> Result<(), Error> {
    check(
        source,
        &[state_parent, identity(state)?],
        Budget::source(limits),
    )?;
    check(state, &[identity(source)?], Budget::CATALOG)
}

struct Budget {
    entries: u64,
    children: usize,
    name_bytes: usize,
    depth: usize,
}

impl Budget {
    // The persisted image spends many more than one byte for each directory
    // or artifact it admits. This walk has its own bound even when the source
    // budget is smaller than the accumulated catalog. State/group/task is the
    // entire owned directory hierarchy.
    const CATALOG: Self = Self {
        entries: MAX_IMAGE as u64,
        children: MAX_IMAGE,
        name_bytes: 4096,
        depth: 2,
    };

    fn source(limits: ScanLimits) -> Self {
        Self {
            entries: limits.objects,
            children: limits.children,
            name_bytes: limits.name_bytes.min(limits.names_bytes),
            depth: limits.depth,
        }
    }
}

struct Frame {
    directory: Directory,
    original: FileInfo,
    entries: Entries,
    children: usize,
}

impl Frame {
    fn open(directory: Directory, forbidden: &[FileIdentity]) -> Result<Self, Error> {
        require_comparable_identity(directory.as_file())?;
        let EntryInfo::Directory(original) = file_info(directory.as_file())? else {
            return Err(ScanError::Changed.into());
        };
        if forbidden.contains(&original.identity) {
            return Err(overlap());
        }
        Ok(Self {
            entries: directory.entries()?,
            directory,
            original,
            children: 0,
        })
    }

    fn verify(&self) -> Result<(), Error> {
        if file_info(self.directory.as_file())? != EntryInfo::Directory(self.original) {
            return Err(ScanError::Changed.into());
        }
        Ok(())
    }
}

fn check(directory: &Directory, forbidden: &[FileIdentity], budget: Budget) -> Result<(), Error> {
    let mut stack = Vec::new();
    stack
        .try_reserve_exact(budget.depth + 1)
        .map_err(|_| ScanError::Limit)?;
    stack.push(Frame::open(directory.duplicate()?, forbidden)?);
    let mut remaining = budget.entries;
    // Each native view is walked independently. Bind mounts of the same inode
    // can expose different child mounts, so identity cannot deduplicate frames.
    while let Some(frame) = stack.last_mut() {
        let Some(name) = frame.entries.next().transpose()? else {
            frame.verify()?;
            stack.pop();
            continue;
        };
        remaining = remaining.checked_sub(1).ok_or(ScanError::Limit)?;
        if frame.children == budget.children || name.as_encoded_bytes().len() > budget.name_bytes {
            return Err(ScanError::Limit.into());
        }
        frame.children += 1;
        let want = frame.directory.entry_info(&name)?;
        if !matches!(want, EntryInfo::Directory(_)) {
            continue;
        }
        let child = frame.directory.open_directory(&name)?;
        let child = Frame::open(child, forbidden)?;
        if EntryInfo::Directory(child.original) != want
            || frame.directory.entry_info(&name)? != want
        {
            return Err(ScanError::Changed.into());
        }
        if stack.len() > budget.depth {
            return Err(ScanError::Limit.into());
        }
        stack.push(child);
    }
    Ok(())
}

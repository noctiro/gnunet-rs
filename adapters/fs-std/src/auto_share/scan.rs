//! Descriptor-anchored sorted stat trees. No file plaintext is read by a scan.
use super::{Error, Stop};
use crate::{
    FileIdentity,
    input_tree::{FrameSource, InputDir, Kind, Selected, SourceError, Stamp, open_observed, stamp},
};
use gnunet_crypto::Hash512State;
use gnunet_native::filesystem::require_comparable_identity;
use std::{ffi::OsStr, fs::File, path::PathBuf};

#[cfg(all(test, unix))]
mod tests;

/// Finite source-enumeration bounds. Symlinks/special files are refused rather
/// than followed; this prevents cycles and publishing outside the selected root.
#[derive(Clone, Copy, Debug)]
pub struct ScanLimits {
    /// Maximum original source objects across the scan.
    pub objects: u64,
    /// Maximum entries in one directory listing.
    pub children: usize,
    /// Maximum raw basename bytes.
    pub name_bytes: usize,
    /// Maximum retained directory-name bytes along the DFS frontier.
    pub names_bytes: usize,
    /// Maximum component depth.
    pub depth: usize,
    /// Maximum logical regular-file bytes across a complete scan.
    pub file_bytes: u64,
}
impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            objects: 65536,
            children: 4096,
            name_bytes: 255,
            names_bytes: 8 * 1024 * 1024,
            depth: 64,
            file_bytes: 256 * 1024 * 1024,
        }
    }
}
impl ScanLimits {
    pub(super) fn validate(self) -> Result<(), Error> {
        if self.objects == 0
            || self.children == 0
            || self.children > 65536
            || self.name_bytes == 0
            || self.name_bytes > 4096
            || self.names_bytes == 0
            || self.names_bytes > 64 * 1024 * 1024
            || self.depth == 0
            || self.depth > 256
        {
            return Err(Error::Binding("invalid auto-share scan limits"));
        }
        Ok(())
    }
}
/// Exact native source condition; no failed/incomplete scan marks an item deleted.
#[derive(Debug)]
pub enum ScanError {
    /// Original source IO/identity/mapping error.
    Source(SourceError),
    /// Root/path changed around the scan.
    Changed,
    /// The original state directory is reachable through the watched tree.
    StateOverlap,
    /// Caller stopped between bounded native operations.
    Stopped,
    /// An explicit source/work/storage limit refused the scan.
    Limit,
}
impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Source(e) => e.fmt(f),
            Self::Changed => f.write_str("auto-share source changed during scan"),
            Self::StateOverlap => {
                f.write_str("auto-share source contains an alias of its state directory")
            }
            Self::Stopped => f.write_str("auto-share scan stopped"),
            Self::Limit => f.write_str("auto-share scan limit exceeded"),
        }
    }
}
impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(e) => Some(e),
            _ => None,
        }
    }
}
impl From<SourceError> for ScanError {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EntryKind {
    File,
    Directory,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub name: Vec<u8>,
    pub fingerprint: [u8; 64],
    pub kind: EntryKind,
    pub bytes: u64,
    pub objects: u64,
}
pub(crate) struct Snapshot {
    pub entries: Vec<Entry>,
    pub objects: u64,
    pub bytes: u64,
}
pub(super) struct Selection {
    pub entry: Entry,
    pub source: Selected,
}
pub(super) struct Watch {
    pub root: PathBuf,
    pub root_id: FileIdentity,
    pub state_id: FileIdentity,
}
struct Frame {
    source: FrameSource,
    next: usize,
}
fn cancelled(stop: &Stop) -> Result<(), ScanError> {
    if stop.requested() {
        Err(ScanError::Stopped)
    } else {
        Ok(())
    }
}
fn check_stamp(file: &File, expected: Stamp) -> Result<(), ScanError> {
    if stamp(file)? != expected {
        return Err(ScanError::Changed);
    }
    Ok(())
}
fn scan_directory(
    file: File,
    expected: Stamp,
    limits: ScanLimits,
    include: impl FnMut(&OsStr) -> bool,
) -> Result<FrameSource, ScanError> {
    let source = FrameSource::scan_including(
        file,
        limits.children,
        limits.name_bytes,
        limits.names_bytes,
        include,
    )?;
    // The listing must describe the same generation the parent supplied to the hash.
    if source.stamp != expected {
        return Err(ScanError::Changed);
    }
    Ok(source)
}

fn reserved(name: &[u8]) -> bool {
    const PREFIX: &[u8] = b".auto-share";
    name.get(..PREFIX.len()).is_some_and(|prefix| {
        if cfg!(windows) {
            prefix.eq_ignore_ascii_case(PREFIX)
        } else {
            prefix == PREFIX
        }
    })
}
fn item(hash: &mut Hash512State, name: &[u8], stamp: Stamp) {
    hash.update(&(name.len() as u64).to_be_bytes());
    hash.update(name);
    stamp.hash(hash)
}
fn copy(bytes: &[u8]) -> Result<Vec<u8>, ScanError> {
    let mut v = Vec::new();
    v.try_reserve_exact(bytes.len())
        .map_err(|_| ScanError::Limit)?;
    v.extend_from_slice(bytes);
    Ok(v)
}
fn tree(
    file: File,
    original: Stamp,
    limits: ScanLimits,
    stop: &Stop,
    excluded_state: Option<FileIdentity>,
) -> Result<([u8; 64], u64, u64), ScanError> {
    cancelled(stop)?;
    if let Some(state) = excluded_state {
        require_comparable_identity(&file).map_err(SourceError::from)?;
        if state == original.identity {
            return Err(ScanError::StateOverlap);
        }
    }
    let mut hash = Hash512State::new();
    hash.update(b"gnunet-rs auto-share stat tree v2\0");
    original.hash(&mut hash);
    let mut objects = 1u64;
    if objects > limits.objects {
        return Err(ScanError::Limit);
    }
    let mut bytes = if original.kind == Kind::File {
        original.bytes
    } else {
        0
    };
    if bytes > limits.file_bytes {
        return Err(ScanError::Limit);
    }
    if original.kind == Kind::File {
        check_stamp(&file, original)?;
        return Ok((hash.finish(), objects, bytes));
    }
    let first = scan_directory(file, original, limits, |_| true)?;
    let mut charged = first.names_bytes;
    let mut stack = Vec::new();
    stack
        .try_reserve_exact(limits.depth)
        .map_err(|_| ScanError::Limit)?;
    stack.push(Frame {
        source: first,
        next: 0,
    });
    while !stack.is_empty() {
        cancelled(stop)?;
        let last = stack.len() - 1;
        if stack[last].next == stack[last].source.names.len() {
            stack[last].source.verify()?;
            charged = charged
                .checked_sub(stack[last].source.names_bytes)
                .ok_or(ScanError::Limit)?;
            hash.update(&[0xff]);
            stack.pop();
            continue;
        }
        let index = stack[last].next;
        stack[last].next += 1;
        let child = stack[last].source.open(index)?;
        let name = &stack[last].source.names[index];
        let observed = name.stamp;
        if let Some(state) = excluded_state {
            require_comparable_identity(&child).map_err(SourceError::from)?;
            if state == observed.identity {
                return Err(ScanError::StateOverlap);
            }
        }
        item(
            &mut hash,
            &gnunet_native::os_bytes::encode(&name.native),
            observed,
        );
        objects = objects
            .checked_add(1)
            .filter(|n| *n <= limits.objects)
            .ok_or(ScanError::Limit)?;
        if observed.kind == Kind::File {
            bytes = bytes
                .checked_add(observed.bytes)
                .filter(|n| *n <= limits.file_bytes)
                .ok_or(ScanError::Limit)?;
            check_stamp(&child, observed)?;
        } else {
            if stack.len() == limits.depth {
                return Err(ScanError::Limit);
            }
            let remaining = limits
                .names_bytes
                .checked_sub(charged)
                .ok_or(ScanError::Limit)?;
            let source = scan_directory(
                child,
                observed,
                ScanLimits {
                    names_bytes: remaining,
                    ..limits
                },
                |_| true,
            )?;
            charged = charged
                .checked_add(source.names_bytes)
                .ok_or(ScanError::Limit)?;
            stack.push(Frame { source, next: 0 });
        }
    }
    Ok((hash.finish(), objects, bytes))
}
pub(super) fn observe(
    watch: &Watch,
    limits: ScanLimits,
    stop: &Stop,
) -> Result<Snapshot, ScanError> {
    cancelled(stop)?;
    let input = InputDir::open(&watch.root)?;
    require_comparable_identity(input.descriptor()).map_err(SourceError::from)?;
    let original = stamp(input.descriptor())?;
    if original.identity != watch.root_id {
        return Err(ScanError::Changed);
    }
    let mut excluded = 0u64;
    // Exclude the private state name before observing it. These names still
    // consume the same enumeration budget as any other top-level entry.
    let mut frame = scan_directory(
        input.descriptor().try_clone().map_err(SourceError::from)?,
        original,
        limits,
        |name| {
            if reserved(name.as_encoded_bytes()) {
                excluded += 1;
                false
            } else {
                true
            }
        },
    )?;
    let object_budget = limits
        .objects
        .checked_sub(excluded)
        .ok_or(ScanError::Limit)?;
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(frame.names.len())
        .map_err(|_| ScanError::Limit)?;
    let mut objects = 0u64;
    let mut bytes = 0u64;
    let mut retained_names = frame.names_bytes;
    for name in frame.names.drain(..) {
        cancelled(stop)?;
        let child = open_observed(&frame.directory, original, &name)?;
        let listed_bytes = name.native.as_encoded_bytes().len();
        let local_name = gnunet_native::os_bytes::encode_owned(name.native);
        retained_names = retained_names
            .checked_sub(listed_bytes)
            .and_then(|bytes| bytes.checked_add(local_name.capacity()))
            .ok_or(ScanError::Limit)?;
        let mut available = limits;
        available.names_bytes = limits
            .names_bytes
            .checked_sub(retained_names)
            .ok_or(ScanError::Limit)?;
        available.objects = object_budget.checked_sub(objects).ok_or(ScanError::Limit)?;
        available.file_bytes = limits
            .file_bytes
            .checked_sub(bytes)
            .ok_or(ScanError::Limit)?;
        let (fingerprint, count, size) =
            tree(child, name.stamp, available, stop, Some(watch.state_id))?;
        objects = objects.checked_add(count).ok_or(ScanError::Limit)?;
        bytes = bytes.checked_add(size).ok_or(ScanError::Limit)?;
        entries.push(Entry {
            name: local_name,
            fingerprint,
            kind: if name.stamp.kind == Kind::File {
                EntryKind::File
            } else {
                EntryKind::Directory
            },
            bytes: size,
            objects: count,
        });
    }
    frame.verify()?;
    let named = InputDir::open(&watch.root)?;
    check_stamp(named.descriptor(), original)?;
    Ok(Snapshot {
        entries,
        objects,
        bytes,
    })
}

/// Recheck one top-level path and retain the source that produced its fingerprint.
pub(super) fn single(
    watch: &Watch,
    name: &[u8],
    limits: ScanLimits,
    stop: &Stop,
) -> Result<Selection, ScanError> {
    cancelled(stop)?;
    if reserved(name) {
        return Err(SourceError::Unsupported.into());
    }
    let directory = InputDir::open(&watch.root)?;
    require_comparable_identity(directory.descriptor()).map_err(SourceError::from)?;
    if stamp(directory.descriptor())?.identity != watch.root_id {
        return Err(ScanError::Changed);
    }
    let component = gnunet_native::os_bytes::decode(name).map_err(SourceError::from)?;
    let source = Selected::from_file(
        watch.root.join(&*component),
        directory.open_child(component.as_ref())?,
    )?;
    let observed = source.stamp();
    let (fingerprint, objects, bytes) = tree(
        source.descriptor().try_clone().map_err(SourceError::from)?,
        observed,
        limits,
        stop,
        Some(watch.state_id),
    )?;
    let named = InputDir::open(&watch.root)?;
    if stamp(named.descriptor())?.identity != watch.root_id {
        return Err(ScanError::Changed);
    }
    let after = named.open_child(component.as_ref())?;
    check_stamp(&after, observed)?;
    source.verify()?;
    Ok(Selection {
        entry: Entry {
            name: copy(name)?,
            fingerprint,
            kind: if observed.kind == Kind::File {
                EntryKind::File
            } else {
                EntryKind::Directory
            },
            bytes,
            objects,
        },
        source,
    })
}
/// Logical bytes of regular files in an owned prepared group; no payload body
/// is read. This is not physical block/RSS accounting or a storage ACK.
pub(super) fn owned_bytes(
    directory: &gnunet_native::filesystem::Directory,
    limits: ScanLimits,
    stop: &Stop,
) -> Result<u64, ScanError> {
    let original = stamp(directory.as_file())?;
    let (_, _, bytes) = tree(
        directory.as_file().try_clone().map_err(SourceError::from)?,
        original,
        limits,
        stop,
        None,
    )?;
    Ok(bytes)
}

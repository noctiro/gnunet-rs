//! Discovery and reverse replay for the installed FS publication helper.
use super::{Budget, Context, Error, Extractor, Limits, MetadataSettings, Policy, metadata};
use crate::{
    Control,
    input_tree::{
        FrameSource, Kind, Name, Selected, SourceError, Stamp, is_unavailable, open_observed, stamp,
    },
};
use gnunet_native::filesystem::Directory;
use std::{
    cell::{Cell, RefCell},
    ffi::OsStr,
    fs::File,
    io,
    path::{Path, PathBuf},
};

/// Streaming notifications for the official directory scanner. The caller
/// owns framing and delivery; an output error stops the scan.
#[derive(Debug)]
pub enum PublishHelperEvent<'a> {
    /// A regular file counted at its original pathname.
    File(&'a Path),
    /// Enter a directory in the counted hierarchy.
    EnterDirectory(&'a Path),
    /// Leave the directory at the top of the hierarchy.
    LeaveDirectory,
    /// A source entry was unavailable during counting.
    SkipFile(&'a Path),
    /// The hierarchy is complete and no more names will be counted.
    CountingDone,
    /// File metadata in the order expected by the scanner's counted tree.
    Metadata {
        /// The exact pathname previously announced for this file.
        path: &'a Path,
        /// The complete GNUnet v2 container, even if it has no items.
        metadata: &'a [u8],
    },
    /// Every counted file was processed and the extractor was closed.
    Finished,
}

/// Count a source, then extract and stream metadata from its checked files.
/// The original root stays open; the hierarchy retains names and identities,
/// and only active ancestors and the current file need open descriptors.
/// The receiving scanner owns publication annotations and cancellation by pipe
/// closure; this operation neither publishes files nor opens any service.
///
/// # Errors
/// A mutation, resource limit, provider fault or failed write aborts the scan.
pub fn scan_publish_helper(
    input: &Path,
    metadata: MetadataSettings,
    mut send: impl FnMut(PublishHelperEvent<'_>) -> io::Result<()>,
) -> Result<(), Error> {
    let limits = Limits::default();
    let policy = Policy {
        extract: metadata.format_extraction_enabled(),
        ..Policy::default()
    };
    policy.validate(limits)?;
    if input.as_os_str().as_encoded_bytes().len() > limits.tree.max_path_bytes {
        return Err(Error::Limit);
    }
    let root = match Selected::open(input) {
        Ok(root) => root,
        Err(error) if is_unavailable(&error) => {
            send(PublishHelperEvent::SkipFile(input))?;
            send(PublishHelperEvent::CountingDone)?;
            send(PublishHelperEvent::Finished)?;
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let mut path = input.to_path_buf();
    let mut count = Counting {
        limits,
        entries: 0,
        names: 0,
        file_bytes: 0,
        memory: Budget {
            used: metadata.retained_bytes()?,
            limit: policy.max_retained_bytes,
        },
    };
    let children = match root.stamp().kind {
        Kind::File => {
            count.file(root.stamp())?;
            send(PublishHelperEvent::File(input))?;
            None
        }
        Kind::Directory => {
            send(PublishHelperEvent::EnterDirectory(input))?;
            let children = count.directory(
                root.descriptor().try_clone()?,
                root.stamp(),
                &mut path,
                0,
                &mut send,
            )?;
            send(PublishHelperEvent::LeaveDirectory)?;
            Some(children)
        }
    };
    send(PublishHelperEvent::CountingDone)?;
    let context = Context {
        budget: RefCell::new(count.memory),
        control: RefCell::new(|_| Control::Continue),
        progress: Cell::new(Default::default()),
    };
    let mut extractor = Extractor::for_output(None, policy, limits, &context, &metadata)?;
    extractor.provider = metadata.open(&context, policy, limits.max_file_bytes)?;
    let source = if policy.extract {
        ReplayMetadata::Extract(&mut extractor)
    } else {
        let wire = super::encode_values(&[], limits.publication_metadata(policy))?;
        context.budget.borrow_mut().add(wire.capacity())?;
        ReplayMetadata::Empty(wire)
    };
    let mut replay = Replay {
        limits,
        source,
        bytes: 0,
        send: &mut send,
    };
    let root_file = root.descriptor();
    let original = root.stamp();
    let result = match children {
        Some(children) => {
            path.clear();
            path.push(input);
            Directory::from_file(root_file)
                .map_err(Error::from)
                .and_then(|root| replay.directory(root, original, children, &mut path))
        }
        None => replay.file(root_file, original, input),
    };
    metadata::finish(
        extractor.provider.take(),
        result.and_then(|()| root.verify().map_err(Error::from)),
    )?;
    send(PublishHelperEvent::Finished)?;
    Ok(())
}

struct CountedDirectory {
    names: Vec<Name>,
    directories: Vec<Self>,
}

struct Counting {
    limits: Limits,
    entries: u64,
    names: usize,
    file_bytes: u64,
    memory: Budget,
}

impl Counting {
    fn file(&mut self, original: Stamp) -> Result<(), Error> {
        self.file_bytes = self
            .file_bytes
            .checked_add(original.bytes)
            .filter(|total| *total <= self.limits.max_source_bytes)
            .ok_or(Error::Limit)?;
        Ok(())
    }

    fn directory(
        &mut self,
        file: File,
        original: Stamp,
        path: &mut PathBuf,
        depth: usize,
        send: &mut impl FnMut(PublishHelperEvent<'_>) -> io::Result<()>,
    ) -> Result<CountedDirectory, Error> {
        let cap = self.limits.tree;
        let (frame, skipped) = FrameSource::scan_skipping(
            file,
            crate::input_tree::Limits {
                max_children: cap
                    .max_children
                    .min(usize::try_from(cap.max_entries - self.entries).unwrap_or(usize::MAX)),
                max_retained_name_bytes: cap.max_retained_name_bytes - self.names,
                ..cap
            },
        )?;
        if frame.stamp != original {
            return Err(Error::SourceChanged);
        }
        let entries = frame.names.len() + skipped.len();
        if depth == cap.max_depth && entries != 0 {
            return Err(Error::Limit);
        }
        self.entries += entries as u64;
        self.names += frame.names_bytes;
        self.memory
            .add(frame.retained_names_bytes().ok_or(Error::Limit)?)?;
        let directory_count = frame
            .names
            .iter()
            .filter(|name| name.stamp.kind == Kind::Directory)
            .count();
        let mut directories = Vec::new();
        directories
            .try_reserve_exact(directory_count)
            .map_err(|_| Error::Limit)?;
        self.memory.add(
            directories
                .capacity()
                .checked_mul(size_of::<CountedDirectory>())
                .ok_or(Error::Limit)?,
        )?;
        for name in skipped {
            push(path, &name, cap.max_path_bytes)?;
            send(PublishHelperEvent::SkipFile(path))?;
            path.pop();
        }
        for name in &frame.names {
            push(path, &name.native, cap.max_path_bytes)?;
            match name.stamp.kind {
                Kind::File => {
                    self.file(name.stamp)?;
                    send(PublishHelperEvent::File(path))?;
                }
                Kind::Directory => {
                    let next = open_observed(&frame.directory, original, name)?;
                    send(PublishHelperEvent::EnterDirectory(path))?;
                    let nested = self.directory(next, name.stamp, path, depth + 1, send)?;
                    send(PublishHelperEvent::LeaveDirectory)?;
                    directories.push(nested);
                }
            }
            path.pop();
        }
        frame.verify()?;
        Ok(CountedDirectory {
            names: frame.names,
            directories,
        })
    }
}

enum ReplayMetadata<'a, 'context, C> {
    Extract(&'a mut Extractor<'context, C>),
    Empty(Vec<u8>),
}

struct Replay<'a, 'context, C, S> {
    limits: Limits,
    source: ReplayMetadata<'a, 'context, C>,
    bytes: u64,
    send: &'a mut S,
}

impl<C, S> Replay<'_, '_, C, S>
where
    C: FnMut(crate::Progress) -> Control,
    S: FnMut(PublishHelperEvent<'_>) -> io::Result<()>,
{
    fn directory(
        &mut self,
        directory: Directory,
        original: Stamp,
        mut children: CountedDirectory,
        path: &mut PathBuf,
    ) -> Result<(), Error> {
        verify(directory.as_file(), original)?;
        // The C scanner prepends each counted sibling to its parent list.
        for name in children.names.into_iter().rev() {
            push(path, &name.native, self.limits.tree.max_path_bytes)?;
            let child = open_observed(&directory, original, &name)?;
            match name.stamp.kind {
                Kind::File => self.file(&child, name.stamp, path)?,
                Kind::Directory => {
                    let nested = children.directories.pop().ok_or(Error::Binding)?;
                    self.directory(Directory::from_owned_file(child)?, name.stamp, nested, path)?;
                }
            }
            path.pop();
        }
        verify(directory.as_file(), original)
    }

    fn file(&mut self, file: &File, original: Stamp, path: &Path) -> Result<(), Error> {
        let object;
        let metadata = match &mut self.source {
            ReplayMetadata::Empty(wire) => wire.as_slice(),
            ReplayMetadata::Extract(extractor) => {
                let maximum = self.limits.object_metadata_bytes(extractor.policy);
                object = extractor.extract_one(file, Path::new(""), false, &[], maximum)?;
                &object.wire
            }
        };
        self.bytes = self
            .bytes
            .checked_add(metadata.len() as u64)
            .filter(|total| *total <= self.limits.max_total_metadata_bytes)
            .ok_or(Error::Limit)?;
        verify(file, original)?;
        (self.send)(PublishHelperEvent::Metadata { path, metadata })?;
        verify(file, original)
    }
}

fn push(path: &mut PathBuf, name: &OsStr, max: usize) -> Result<(), Error> {
    let additional = name.as_encoded_bytes().len() + 1;
    if path
        .as_os_str()
        .as_encoded_bytes()
        .len()
        .saturating_add(additional)
        > max
    {
        return Err(Error::Limit);
    }
    path.try_reserve(additional).map_err(|_| Error::Limit)?;
    path.push(name);
    Ok(())
}

fn verify(file: &File, original: Stamp) -> Result<(), Error> {
    if stamp(file)? != original {
        return Err(SourceError::Changed.into());
    }
    Ok(())
}

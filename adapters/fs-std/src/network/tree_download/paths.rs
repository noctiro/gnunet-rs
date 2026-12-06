//! Bounded path admission from authenticated parent entries.
use super::{TreeDownloadOptions, indexed::Index, suggested_name};
use crate::{Error, Result, output::MAX_OUTPUT_PATH_UNITS};
use gnunet_fs::{
    Uri,
    directory::{self as dir, VerifiedEntry, walk},
};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

/// A checked native component with its original spelling for index placement.
pub(super) struct MemberName<'a> {
    original: &'a [u8],
    component: &'a [u8],
    native: &'a OsStr,
}

impl<'a> MemberName<'a> {
    fn original_component(original: &'a [u8], kind: walk::Kind) -> Result<Self> {
        let component = if kind == walk::Kind::Directory {
            original.strip_suffix(b"/").unwrap_or(original)
        } else {
            original
        };
        Self::checked(original, component)
    }

    fn suggested_component(suggestion: &'a [u8]) -> Result<Self> {
        let end = suggestion
            .iter()
            .rposition(|byte| *byte != b'/')
            .map_or(0, |last| last + 1);
        Self::checked(suggestion, &suggestion[..end])
    }

    fn checked(original: &'a [u8], component: &'a [u8]) -> Result<Self> {
        validate_name(component)?;
        let native = crate::output::from_protocol_name(component)?;
        #[cfg(windows)]
        gnunet_native::paths::validate_win32_component(native)?;
        Ok(Self {
            original,
            component,
            native,
        })
    }

    pub(super) fn original(&self) -> &[u8] {
        self.original
    }

    pub(super) fn native(&self) -> &OsStr {
        self.native
    }
}

pub(crate) struct Job {
    pub id: [u8; 64],
    pub parent: Option<[u8; 64]>,
    pub kind: walk::Kind,
    pub(crate) path: Arc<PathBuf>,
    pub(crate) index: Option<Index>,
    pub(crate) target: [u8; 32],
    pub(crate) inline: Option<Vec<u8>>,
}
#[derive(Default)]
pub(crate) struct Paths {
    pub(crate) jobs: Vec<Job>,
    pub(crate) names: BTreeSet<Arc<PathBuf>>,
    pub(crate) reserved_temporaries: BTreeSet<OsString>,
    pub(crate) path_bytes: usize,
    pub(crate) inline_bytes: usize,
}
impl Paths {
    pub(super) fn add_root(
        &mut self,
        mut root: Job,
        input: crate::network::DownloadContent<'_>,
        options: TreeDownloadOptions,
    ) -> Result<()> {
        self.jobs.try_reserve(1).map_err(|_| Error::Limit)?;
        let (inline, inline_charge) = self.inline_hint(Some(input), options)?;
        if let Some(index) = &root.index {
            self.path_bytes = Self::charge_name(0, index.path(), options.limits.max_path_bytes)?;
            if let Index::InTree(path) = index {
                self.names.insert(Arc::clone(path));
            }
        }
        root.inline = inline;
        self.jobs.push(root);
        self.inline_bytes = inline_charge;
        Ok(())
    }

    pub(crate) fn admit(
        &mut self,
        owner: &mut walk::GrowingWalk<'_>,
        parent: walk::AttemptId<'_>,
        base: &Path,
        verified: VerifiedEntry<'_>,
        options: TreeDownloadOptions,
    ) -> Result<()> {
        let parsed = verified.parse_uri()?;
        let entry = verified.entry();
        let uri = parsed.uri();
        let indexed = self.jobs.first().is_some_and(|root| root.index.is_some());
        let original = dir::filename(entry.metadata.items());
        let suggestion;
        let offset_name;
        let (name, kind) = if indexed && original.is_none() {
            suggestion = suggested_name::suggest(
                entry.metadata,
                *uri,
                options
                    .limits
                    .max_path_bytes
                    .saturating_sub(self.path_bytes),
            )?;
            (
                MemberName::suggested_component(&suggestion.name)?,
                suggestion.kind,
            )
        } else {
            let original = if let Some(original) = original {
                original
            } else {
                offset_name = format!("entry-{}", entry.range.start);
                offset_name.as_bytes()
            };
            let kind = if dir::claims_directory(entry.metadata.items()) == Some(true) {
                walk::Kind::Directory
            } else {
                walk::Kind::File
            };
            (MemberName::original_component(original, kind)?, kind)
        };
        let (path, index) = if indexed && kind == walk::Kind::Directory {
            let (path, index) = super::indexed::member(base, &name)?;
            (path, Some(index))
        } else {
            (base.join(name.native()), None)
        };
        let mut charged = self.admit_name(self.path_bytes, &path, options.limits.max_path_bytes)?;
        if let Some(index) = &index {
            charged = self.admit_name(charged, index, options.limits.max_path_bytes)?;
        }
        let content = match uri {
            Uri::Content(c) => Some(*c),
            Uri::Location(c) => Some(c.content()),
            _ => None,
        };
        let input = content.map(|content| {
            crate::network::DownloadContent::from_metadata(content, entry.metadata.items())
        });
        let (inline, inline_charge) = self.inline_hint(input, options)?;
        self.jobs.try_reserve(1).map_err(|_| Error::Limit)?;
        let admission = owner.admit_parsed(parent, &parsed, kind)?;
        let task = match admission {
            walk::Admission::Queued(task) | walk::Admission::Namespace(task) => task,
            _ => return Err(Error::Corrupt),
        };
        if owner.ordinal(task)? != self.jobs.len() {
            return Err(Error::Corrupt);
        }
        let path = Arc::new(path);
        for name in std::iter::once(path.as_ref()).chain(index.as_ref()) {
            if let Some(name) = name
                .file_name()
                .filter(|name| crate::output::temporary_name_valid(name))
            {
                self.reserved_temporaries.insert(name.to_owned());
            }
        }
        let index = index.map(|index| {
            let index = Arc::new(index);
            self.names.insert(Arc::clone(&index));
            Index::InTree(index)
        });
        self.names.insert(path.clone());
        let parent_id = self
            .jobs
            .get(owner.ordinal(parent.task())?)
            .ok_or(Error::Corrupt)?
            .id;
        let mut binding = gnunet_crypto::Hash512State::new();
        binding.update(b"GNUnet Rust directory member v1\0");
        binding.update(&parent_id);
        binding.update(&verified.source().key);
        binding.update(&verified.source().query);
        binding.update(&verified.source().size.to_be_bytes());
        binding.update(&entry.range.start.to_be_bytes());
        binding.update(&entry.range.end.to_be_bytes());
        binding.update(&(entry.raw_uri.len() as u64).to_be_bytes());
        binding.update(entry.raw_uri);
        binding.update(&(name.component.len() as u64).to_be_bytes());
        binding.update(name.component);
        binding.update(&[if kind == walk::Kind::Directory { 1 } else { 0 }]);
        self.jobs.push(Job {
            id: binding.finish(),
            parent: Some(parent_id),
            kind,
            path,
            index,
            target: match uri {
                Uri::Location(loc) => *loc.peer().as_bytes(),
                _ => [0; 32],
            },
            inline,
        });
        self.path_bytes = charged;
        self.inline_bytes = inline_charge;
        Ok(())
    }

    pub(super) fn inline_available(&self, options: TreeDownloadOptions) -> usize {
        options
            .limits
            .max_total_inline_bytes
            .saturating_sub(self.inline_bytes)
            .min(options.limits.max_inline_bytes)
    }

    pub(super) fn resolve(
        &mut self,
        index: usize,
        child: super::namespace::ResolvedChild,
    ) -> Result<()> {
        let peer = child.peer();
        let hint = child.into_hint();
        let charge = self.inline_charge(hint.as_deref())?;
        let job = self.jobs.get_mut(index).ok_or(Error::Corrupt)?;
        job.inline = hint;
        job.target = peer;
        self.inline_bytes = charge;
        Ok(())
    }

    fn inline_hint(
        &self,
        input: Option<crate::network::DownloadContent<'_>>,
        options: TreeDownloadOptions,
    ) -> Result<(Option<Vec<u8>>, usize)> {
        let hint = if let Some(input) = input {
            input.retain_hint(self.inline_available(options))?
        } else {
            None
        };
        let charge = self.inline_charge(hint.as_deref())?;
        Ok((hint, charge))
    }

    fn inline_charge(&self, hint: Option<&[u8]>) -> Result<usize> {
        self.inline_bytes
            .checked_add(hint.map_or(0, <[u8]>::len))
            .ok_or(Error::Limit)
    }

    fn admit_name(&self, charged: usize, path: &PathBuf, limit: usize) -> Result<usize> {
        let charged = Self::charge_name(charged, path, limit)?;
        if self.names.contains(path) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "directory entries name the same output path",
            )
            .into());
        }
        Ok(charged)
    }

    fn charge_name(charged: usize, path: &Path, limit: usize) -> Result<usize> {
        let bytes = path.as_os_str().as_encoded_bytes().len();
        if bytes > MAX_OUTPUT_PATH_UNITS {
            return Err(Error::Limit);
        }
        charged
            .checked_add(bytes)
            .filter(|value| *value <= limit)
            .ok_or(Error::Limit)
    }
}
fn validate_name(name: &[u8]) -> Result<()> {
    if name.is_empty()
        || name == b"."
        || name == b".."
        || name.iter().any(|b| matches!(b, b'/' | b'\\' | 0))
        || (name.len() >= 2 && name[0].is_ascii_alphabetic() && name[1] == b':')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory entry is not a safe output basename",
        )
        .into());
    }
    Ok(())
}

pub(crate) fn root_id(content: gnunet_fs::Content) -> [u8; 64] {
    let mut hash = gnunet_crypto::Hash512State::new();
    hash.update(b"GNUnet Rust directory root v1\0");
    hash.update(&content.key);
    hash.update(&content.query);
    hash.update(&content.size.to_be_bytes());
    hash.finish()
}

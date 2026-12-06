//! Native placement of official recursive download indices.
use super::paths::MemberName;
use crate::{Error, OutputDir, Result, output::components};
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    sync::Arc,
};

const EXTENSION: &str = ".gnd";

/// Checked paths for a recursive `gnunet-download` destination.
///
/// `album.gnd` retains the index alongside the `album` extraction root;
/// `album/.gnd` retains it inside that root. A bare `.gnd` uses the current
/// directory as the extraction root.
#[derive(Debug)]
pub struct IndexedDestination<'a> {
    parent: &'a Path,
    parent_mode: ParentMode,
    pub(super) root: PathBuf,
    pub(super) index: Index,
}

#[derive(Debug, Clone, Copy)]
enum ParentMode {
    Existing,
    CreateMissing,
}

impl<'a> IndexedDestination<'a> {
    /// Select indexed recursion only for paths ending in the exact official
    /// suffix. The selected root and index are checked before touching disk.
    ///
    /// # Errors
    ///
    /// A path with the suffix cannot name an unsafe native output component.
    pub fn for_path(path: &'a Path) -> Result<Option<Self>> {
        Self::parse(path, ParentMode::Existing)
    }

    /// Select indexed recursion and allow creation of missing ancestors of the
    /// caller's output path when the transfer opens its destination.
    ///
    /// # Errors
    ///
    /// A path with the suffix cannot name an unsafe native output component.
    pub fn for_path_creating_parents(path: &'a Path) -> Result<Option<Self>> {
        Self::parse(path, ParentMode::CreateMissing)
    }

    fn parse(path: &'a Path, parent_mode: ParentMode) -> Result<Option<Self>> {
        if !path
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(EXTENSION.as_bytes())
        {
            return Ok(None);
        }
        let name = path.file_name().ok_or_else(invalid_name)?;
        let parent = path.parent().ok_or_else(invalid_name)?;
        let (parent, root, index) = if let Some(stem) = stem(name)? {
            (
                parent,
                PathBuf::from(&*stem),
                Index::BesideRoot(PathBuf::from(name)),
            )
        } else if let Some(root) = parent.file_name() {
            (
                parent.parent().ok_or_else(invalid_name)?,
                PathBuf::from(root),
                Index::InTree(Arc::new(PathBuf::from(name))),
            )
        } else {
            (
                parent,
                PathBuf::new(),
                Index::InTree(Arc::new(PathBuf::from(name))),
            )
        };
        components(index.path())?;
        if !root.as_os_str().is_empty() {
            components(&root)?;
        }
        Ok(Some(Self {
            parent: if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            },
            parent_mode,
            root,
            index,
        }))
    }

    pub(super) fn open_parent(&self) -> Result<OutputDir> {
        match self.parent_mode {
            ParentMode::Existing => OutputDir::open(self.parent),
            ParentMode::CreateMissing => OutputDir::open_or_create(self.parent),
        }
    }

    pub(super) fn output_path(&self) -> PathBuf {
        self.index.output_path(&self.root)
    }
}

/// An index is addressed from either the held parent or the held extraction root.
#[derive(Clone, Debug)]
pub(crate) enum Index {
    BesideRoot(PathBuf),
    InTree(Arc<PathBuf>),
}

impl Index {
    pub(super) fn path(&self) -> &Path {
        match self {
            Self::BesideRoot(path) => path,
            Self::InTree(path) => path,
        }
    }

    pub(super) fn output_path(&self, root: &Path) -> PathBuf {
        match self {
            Self::BesideRoot(path) => root.parent().unwrap_or_else(|| Path::new("")).join(path),
            Self::InTree(path) => root.join(path.as_ref()),
        }
    }
}

fn invalid_name() -> Error {
    gnunet_types::Error::InvalidInput.into()
}

fn stem(name: &OsStr) -> Result<Option<std::borrow::Cow<'_, OsStr>>> {
    name.as_encoded_bytes()
        .strip_suffix(EXTENSION.as_bytes())
        .filter(|stem| !stem.is_empty())
        .map(gnunet_native::os_bytes::decode)
        .transpose()
        .map_err(Error::from)
}

pub(super) fn member(base: &Path, name: &MemberName<'_>) -> Result<(PathBuf, PathBuf)> {
    let native = name.native();
    let (output, index) = if name.original().ends_with(EXTENSION.as_bytes()) {
        // The suffix selects an index only before removal of the directory marker.
        let stem = stem(native)?.ok_or_else(invalid_name)?;
        (base.join(stem), base.join(native))
    } else {
        let mut index = native.to_os_string();
        index.push(EXTENSION);
        (base.join(native), base.join(index))
    };
    components(&output)?;
    components(&index)?;
    Ok((output, index))
}

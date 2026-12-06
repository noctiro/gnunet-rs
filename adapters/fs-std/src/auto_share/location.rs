//! Selection of the watched root and the separately owned catalog namespace.
use super::{Error, Limits, STATE, catalog::Catalog, component};
use gnunet_native::filesystem::{
    BoundDirectory, Directory, FileIdentity, require_comparable_identity,
};
use std::{
    ffi::{OsStr, OsString},
    io,
    path::{Component, Path, PathBuf},
};
mod separation;

/// An exact, absolute external state path beneath an existing parent.
#[derive(Clone, Debug)]
pub struct ExternalState {
    parent: PathBuf,
    name: OsString,
}

impl ExternalState {
    /// Validate the path shape without touching the filesystem.
    ///
    /// # Errors
    /// Refuses relative paths, parent traversal, and invalid child names.
    pub fn new(path: PathBuf) -> Result<Self, Error> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(Error::Binding(
                "auto-share state requires an absolute child path",
            ));
        };
        if !path.is_absolute()
            || path.components().any(|part| part == Component::ParentDir)
            || path.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(Error::Binding(
                "auto-share state requires an absolute child path",
            ));
        }
        Directory::validate_name(name)?;
        Ok(Self {
            parent: parent.into(),
            name: name.into(),
        })
    }

    /// Exclusively initialize fresh external state for this watched directory.
    /// Call under the account that will later run the publisher.
    ///
    /// # Errors
    /// Refuses an existing child, an overlapping location, insufficient
    /// durability, or a native error. A partially initialized child can remain.
    pub fn initialize(&self, source: &Path, limits: Limits) -> Result<(), Error> {
        limits.validate()?;
        Catalog::initialize(source, self, limits)
    }
}

/// Choose the watched directory and where its catalog and tasks are kept.
#[derive(Clone, Copy, Debug)]
pub enum Location<'a> {
    /// Keep state beside the source entries in the reserved private child.
    Inline(&'a Path),
    /// Open previously initialized state outside the watched tree.
    External {
        /// Directory whose files remain the source of indexed data.
        source: &'a Path,
        /// Explicit external catalog location.
        state: &'a ExternalState,
    },
}

pub(super) struct Placement {
    pub source: PathBuf,
    source_directory: Directory,
    pub source_id: FileIdentity,
    pub state_path: PathBuf,
    state_name: OsString,
    state: State,
}

enum State {
    Inline,
    External {
        parent: BoundDirectory,
        catalog: ExternalCatalog,
    },
}

enum ExternalCatalog {
    New,
    Existing {
        // Pin the checked identity until the store acquires its own handle.
        _directory: Directory,
        id: FileIdentity,
    },
}

pub(super) enum Access {
    Create,
    Reopen(Option<FileIdentity>),
}

enum Request<'a> {
    Open(Location<'a>),
    Initialize {
        source: &'a Path,
        state: &'a ExternalState,
    },
}

impl Placement {
    pub fn open(location: Location<'_>, limits: Limits) -> Result<Self, Error> {
        Self::select(Request::Open(location), limits)
    }

    pub fn initialize(source: &Path, state: &ExternalState, limits: Limits) -> Result<Self, Error> {
        Self::select(Request::Initialize { source, state }, limits)
    }

    fn select(request: Request<'_>, limits: Limits) -> Result<Self, Error> {
        let (source, external) = match request {
            Request::Open(Location::Inline(source)) => (source, None),
            Request::Open(Location::External { source, state }) => {
                (source, Some((state, ExternalIntent::Reopen)))
            }
            Request::Initialize { source, state } => {
                (source, Some((state, ExternalIntent::Create)))
            }
        };
        let source = std::fs::canonicalize(source)?;
        let source_directory = Directory::open(&source)?;
        let source_id = identity(&source_directory)?;
        let (state_path, state_name, state) = if let Some((state, intent)) = external {
            let parent_path = std::fs::canonicalize(&state.parent)?;
            let parent = BoundDirectory::open(&parent_path)?;
            if source.starts_with(parent_path.join(&state.name))
                || ancestor_has(&parent_path, source_id)?
            {
                return Err(overlap());
            }
            require_comparable_identity(parent.directory().as_file())?;
            let parent_id = identity(parent.directory())?;
            let catalog = match intent {
                ExternalIntent::Create => {
                    match parent.directory().entry_info(&state.name) {
                        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists).into()),
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                    }
                    separation::check_new(&source_directory, parent_id, limits.scan)?;
                    ExternalCatalog::New
                }
                ExternalIntent::Reopen => {
                    let directory = parent.directory().open_directory(&state.name)?;
                    let id = identity(&directory)?;
                    if ancestor_has(&source, id)? {
                        return Err(overlap());
                    }
                    separation::check_existing(
                        &source_directory,
                        parent_id,
                        &directory,
                        limits.scan,
                    )?;
                    ExternalCatalog::Existing {
                        _directory: directory,
                        id,
                    }
                }
            };
            (
                parent_path.join(&state.name),
                state.name.clone(),
                State::External { parent, catalog },
            )
        } else {
            let name = component(STATE)?.into_owned();
            (source.join(&name), name, State::Inline)
        };
        Ok(Self {
            source,
            source_directory,
            source_id,
            state_path,
            state_name,
            state,
        })
    }

    pub fn parent(&self) -> &Directory {
        match &self.state {
            State::Inline => &self.source_directory,
            State::External { parent, .. } => parent.directory(),
        }
    }

    pub fn name(&self) -> &OsStr {
        &self.state_name
    }

    pub fn access(&self) -> Result<Access, Error> {
        match &self.state {
            State::Inline => match self.source_directory.entry_info(self.name()) {
                Ok(_) => Ok(Access::Reopen(None)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Access::Create),
                Err(error) => Err(error.into()),
            },
            State::External { catalog, .. } => match catalog {
                ExternalCatalog::New => Ok(Access::Create),
                ExternalCatalog::Existing { id, .. } => Ok(Access::Reopen(Some(*id))),
            },
        }
    }

    pub fn verify_parent(&self) -> Result<(), Error> {
        let source = Directory::open(&self.source)?;
        if identity(&source)? != self.source_id {
            return Err(Error::Binding("auto-share original directory changed"));
        }
        if let State::External { parent, .. } = &self.state {
            parent.verify()?;
        }
        Ok(())
    }
}

enum ExternalIntent {
    Create,
    Reopen,
}

fn overlap() -> Error {
    Error::Binding("auto-share source and external state overlap")
}

fn identity(directory: &Directory) -> io::Result<FileIdentity> {
    FileIdentity::of(directory.as_file())
}

fn ancestor_has(path: &Path, expected: FileIdentity) -> io::Result<bool> {
    for ancestor in path.ancestors().filter(|part| part.is_absolute()) {
        if Directory::identity_at(ancestor)? == expected {
            return Ok(true);
        }
    }
    Ok(false)
}

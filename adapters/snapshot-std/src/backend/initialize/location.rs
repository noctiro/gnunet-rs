//! The original parent lease used for store initialization and recovery.
use super::{Directory, DirectoryBarrier, Error, Failure, failure, os};
use gnunet_native::filesystem::FileIdentity;
use std::{
    ffi::OsStr,
    fs, io,
    path::{Component, Path, PathBuf},
};

pub(in crate::backend) enum Location<'a> {
    Direct(&'a Path, DirectoryBarrier),
    DurableUnder { root: Root<'a>, directory: &'a Path },
}

#[derive(Clone, Copy)]
pub(in crate::backend) enum Root<'a> {
    Existing(&'a Path),
    Provisionable(&'a Path),
}

impl<'a> Location<'a> {
    pub(in crate::backend) fn barrier(&self) -> DirectoryBarrier {
        match self {
            Self::Direct(_, barrier) => *barrier,
            Self::DurableUnder { .. } => DirectoryBarrier::Require,
        }
    }

    pub(super) fn select(&self, allow_creation: bool) -> Result<(Parent<'a>, &'a OsStr), Failure> {
        match *self {
            Self::Direct(path, barrier) => {
                if matches!(barrier, DirectoryBarrier::Require) && !absolute_without_parent(path) {
                    return Err(failure("durable-path", Error::InvalidInput, None));
                }
                let name = path
                    .file_name()
                    .ok_or_else(|| failure("store-component", Error::InvalidInput, None))?;
                Directory::validate_name(name).map_err(|error| os("store-component", error))?;
                let parent = path
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or(Path::new("."));
                Ok((Parent::open(parent)?, name))
            }
            Self::DurableUnder { root, directory } => {
                Parent::under(root, directory, allow_creation)
            }
        }
    }
}

fn absolute_without_parent(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|part| part == Component::ParentDir)
}

pub(super) struct Parent<'a> {
    root: Directory,
    root_path: PathBuf,
    root_id: FileIdentity,
    children: Vec<(&'a OsStr, Directory)>,
}

impl<'a> Parent<'a> {
    fn open(path: &Path) -> Result<Self, Failure> {
        let root = Directory::open(path).map_err(|error| os("open-parent", error))?;
        let root_path = fs::canonicalize(path).map_err(|error| os("canonical-parent", error))?;
        Self::bind(root, root_path)
    }

    fn bind(root: Directory, root_path: PathBuf) -> Result<Self, Failure> {
        let root_id =
            FileIdentity::of(root.as_file()).map_err(|error| os("parent-identity", error))?;
        let owner = Self {
            root,
            root_path,
            root_id,
            children: Vec::new(),
        };
        owner.verify()?;
        Ok(owner)
    }

    fn under(
        root: Root<'a>,
        directory: &'a Path,
        allow_creation: bool,
    ) -> Result<(Self, &'a OsStr), Failure> {
        let invalid = || failure("managed-parent-path", Error::InvalidInput, None);
        let (Root::Existing(base) | Root::Provisionable(base)) = root;
        if !absolute_without_parent(base) || !directory.is_absolute() {
            return Err(invalid());
        }
        let relative = directory.strip_prefix(base).map_err(|_| invalid())?;
        let names = relative
            .components()
            .map(|part| match part {
                Component::Normal(name) => {
                    Directory::validate_name(name).map_err(|_| invalid())?;
                    Ok(name)
                }
                _ => Err(invalid()),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (&name, parents) = names.split_last().ok_or_else(invalid)?;
        let (mut owner, base_name) = Self::anchor(root)?;
        owner
            .children
            .reserve_exact(parents.len() + usize::from(base_name.is_some()));
        for part in base_name.into_iter().chain(parents.iter().copied()) {
            let parent = owner.directory();
            let child = match parent.open_directory(part) {
                Err(error) if allow_creation && error.kind() == io::ErrorKind::NotFound => {
                    parent.ensure_directory(part)
                }
                result => result,
            }
            .map_err(|error| os("managed-parent-open", error))?;
            child
                .validate_namespace()
                .map_err(|error| os("managed-parent-policy", error))?;
            // An existing name may have been left by a process that never synced it.
            let sync = parent
                .sync()
                .map_err(|error| os("managed-parent-sync", error))?;
            DirectoryBarrier::Require.check(sync, "managed-parent-sync", Error::Unsupported)?;
            owner.children.push((part, child));
        }
        owner.verify()?;
        Ok((owner, name))
    }

    fn anchor(root: Root<'a>) -> Result<(Self, Option<&'a OsStr>), Failure> {
        let (Root::Existing(base) | Root::Provisionable(base)) = root;
        if let Root::Provisionable(_) = root
            && let Some(parent) = base.parent()
            && let Some(name) = base.file_name()
        {
            Directory::validate_name(name).map_err(|error| os("managed-root-name", error))?;
            if let Some(owner) = Self::provisioning_parent(parent)? {
                return Ok((owner, Some(name)));
            }
        }
        let owner = Self::open(base)?;
        owner
            .root
            .validate_namespace()
            .map_err(|error| os("managed-root-policy", error))?;
        Ok((owner, None))
    }

    fn provisioning_parent(path: &Path) -> Result<Option<Self>, Failure> {
        // An alias is allowed in the configured ancestry, not at the root name
        // or below it. Retain the resolved original parent before creating names.
        let selected: io::Result<_> = (|| {
            let path = fs::canonicalize(path)?;
            let directory = Directory::open(&path)?;
            directory.validate_namespace()?;
            Ok((directory, path))
        })();
        match selected {
            Ok((directory, path)) => Self::bind(directory, path).map(Some),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(None),
            Err(error) => Err(os("managed-root-parent", error)),
        }
    }

    pub(super) fn directory(&self) -> &Directory {
        self.children.last().map_or(&self.root, |(_, dir)| dir)
    }

    pub(super) fn child_path(&self, name: &OsStr) -> PathBuf {
        let mut path = self.root_path.clone();
        path.extend(self.children.iter().map(|(name, _)| name));
        path.push(name);
        path
    }

    pub(super) fn verify(&self) -> Result<(), Failure> {
        let lost = || failure("parent-replaced", Error::OutcomeUnknown, None);
        if Directory::identity_at(&self.root_path).map_err(|error| os("parent-fence", error))?
            != self.root_id
        {
            return Err(lost());
        }
        let mut parent = &self.root;
        for &(name, ref child) in &self.children {
            if !parent
                .same_directory(name, child)
                .map_err(|error| os("parent-fence", error))?
            {
                return Err(lost());
            }
            parent = child;
        }
        Ok(())
    }
}

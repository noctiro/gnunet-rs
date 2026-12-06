use crate::{Error, Fault, OpenMode};
use gnunet_native::filesystem::{Directory, EntryInfo, FileIdentity, private_parents};
use rusqlite::{Connection, OpenFlags};
use std::{ffi::OsStr, io, path::Path};

pub(crate) fn open(filename: &Path, mode: OpenMode) -> Result<Connection, Error> {
    let (Some(parent), Some(leaf)) = (filename.parent(), filename.file_name()) else {
        return Err(Error::fault("database-path", Fault::InvalidInput));
    };
    if !filename.is_absolute() {
        return Err(Error::fault("database-path", Fault::InvalidInput));
    }
    let directory_error = |error| Error::io("database-directory", &error);
    if mode == OpenMode::Create {
        private_parents(filename).map_err(directory_error)?;
    }
    let directory = Directory::open(parent).map_err(|error| {
        if mode == OpenMode::Existing && error.kind() == io::ErrorKind::NotFound {
            Error::fault("initialization-disabled", Fault::Storage)
        } else {
            directory_error(error)
        }
    })?;
    directory.validate_private().map_err(directory_error)?;
    // Observe names without opening another descriptor to SQLite's locked file.
    if !ordinary_or_missing(&directory, leaf)? && mode == OpenMode::Existing {
        return Err(Error::fault("initialization-disabled", Fault::Storage));
    }
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut companion = leaf.to_os_string();
        companion.push(suffix);
        let _exists = ordinary_or_missing(&directory, &companion)?;
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    if mode == OpenMode::Create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    // Match the checked directory before handing it to SQLite's named VFS.
    // This resolves system aliases on Unix and preserves a verbatim path on
    // Windows so the preflight and VFS use the same leaf spelling.
    let resolved = std::fs::canonicalize(parent).map_err(directory_error)?;
    if Directory::identity_at(&resolved).map_err(directory_error)?
        != FileIdentity::of(directory.as_file()).map_err(directory_error)?
    {
        return Err(Error::fault("database-directory", Fault::Stale));
    }
    Connection::open_with_flags(resolved.join(leaf), flags)
        .map_err(|error| Error::sqlite("open", error))
}

fn ordinary_or_missing(directory: &Directory, name: &OsStr) -> Result<bool, Error> {
    match directory.entry_info(name) {
        Ok(EntryInfo::File(_)) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Ok(_) => Err(Error::fault("database-entry", Fault::InvalidInput)),
        Err(error) => Err(Error::io("database-entry", &error)),
    }
}

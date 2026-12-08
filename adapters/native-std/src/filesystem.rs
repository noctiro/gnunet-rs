//! Original directories, native access checks and explicit naming barriers.
mod bound;
mod close;
#[cfg(target_os = "freebsd")]
mod freebsd;
#[cfg(any(target_os = "android", all(test, unix)))]
mod private_publication;
#[cfg(target_os = "android")]
pub use private_publication::{PrivatePublication, RenameFailure};
mod identity;
pub use close::close;
mod info;
mod links;
mod lock;
#[cfg(windows)]
mod mapping;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
mod mount;
mod open;
mod parents;
mod private_data;
pub mod publication;
mod reader;
mod snapshot;
mod special;
#[cfg(windows)]
pub use crate::paths::relative::DirectoryClaim;
pub use bound::{BoundDirectory, WriterNamespace};
pub use links::file_links;
pub use lock::ExclusiveFile;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
pub use mount::MountPoint;
pub use parents::private_parents;
pub use private_data::private_data_file_info;
pub use snapshot::{
    FileSnapshot, PrivateFileSnapshot, PrivateSnapshotError, SnapshotContents, SnapshotStream,
};
mod readonly;
mod times;
pub use identity::{FileIdentity, FileIdentityParts, InvalidIdentity};
pub use info::{EntryInfo, FileInfo, file_info};
#[cfg(windows)]
pub use mapping::ReadMapping;
pub use open::open_regular;
pub use reader::FileReader;
pub use readonly::validate_readonly;
mod entries;
pub use entries::Entries;
mod directories;
pub use directories::CreateDirectoryError;
#[cfg(any(target_os = "android", target_os = "linux"))]
mod linux_rename;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
pub use crate::paths::Directory;
pub use times::{FileTimes, file_times};
#[cfg(unix)]
pub use unix::{Directory, validate_private_file};

/// Refuse alias layers known to replace the backing device identity of an
/// open file or directory. FreeBSD nullfs and unionfs report their own IDs.
///
/// # Errors
/// Refuses an unsupported alias layer or a failed native filesystem query.
pub fn require_comparable_identity(file: &std::fs::File) -> std::io::Result<()> {
    #[cfg(target_os = "freebsd")]
    freebsd::require_comparable_identity(file)?;
    #[cfg(not(target_os = "freebsd"))]
    let _ = file;
    Ok(())
}

/// Read the file-kind bits from a Unix stat result, excluding permission bits.
#[cfg(unix)]
pub fn stat_file_kind(stat: &libc::stat) -> libc::mode_t {
    // On 32-bit Android the stat field is wider than mode_t. Only the file
    // type bits are needed and all are representable by mode_t.
    let mode: libc::mode_t = stat.st_mode as _;
    mode & libc::S_IFMT
}

#[cfg(windows)]
/// Qualify an ordinary file's process-user owner and restrictive DACL.
/// Administrative principals remain trusted. This grants no namespace authority.
pub fn validate_private_file(file: &std::fs::File) -> std::io::Result<()> {
    if !crate::paths::is_regular_file(file)? {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ordinary private file required",
        ));
    }
    crate::identity::validate_private(file)
}

/// Qualify an original ordinary private file with exactly one native hard link,
/// returning its complete identity observation. Unix reuses one metadata
/// snapshot for mode, owner, link count and identity. This grants no naming or
/// mutation authority; administrative namespace exclusion stays with the caller.
pub fn private_single_file_identity(file: &std::fs::File) -> std::io::Result<FileIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = unix::private_metadata(file)?;
        require_single_link(meta.nlink())?;
        Ok(FileIdentity::from_metadata(&meta))
    }
    #[cfg(windows)]
    {
        validate_private_file(file)?;
        require_single_link(file_links(file)?)?;
        FileIdentity::of(file)
    }
}

fn require_single_link(links: impl Into<u64>) -> std::io::Result<()> {
    if links.into() != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "single-link private file required",
        ));
    }
    Ok(())
}

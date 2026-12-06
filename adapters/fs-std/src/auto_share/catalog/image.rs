//! Sealed snapshot replacement, retained read leases and independent naming barriers.
use super::{Error, IMAGE, MAX_IMAGE, NEXT, io as failure};
#[cfg(target_os = "freebsd")]
use gnunet_crypto::Hash256State;
use gnunet_native::{
    DirectorySync,
    filesystem::{
        self, Directory, EntryInfo, FileInfo, PrivateFileSnapshot, PrivateSnapshotError,
        private_data_file_info, publication,
    },
};
use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read, Write},
};
#[cfg(test)]
mod tests;

pub(super) struct Image {
    directory: Directory,
    original: Option<Original>,
    naming_sync: Option<DirectorySync>,
}
struct Original {
    file: File,
    snapshot: PrivateFileSnapshot,
}

struct ReadExtent<'a> {
    source: io::Take<&'a File>,
    failure: Option<io::Error>,
    #[cfg(target_os = "freebsd")]
    digest: Hash256State,
}

impl Read for ReadExtent<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if let Some(error) = &self.failure {
            return Err(error.kind().into());
        }
        match self.source.read(bytes) {
            Err(error) if error.kind() != io::ErrorKind::Interrupted => {
                let kind = error.kind();
                self.failure = Some(error);
                Err(kind.into())
            }
            Ok(n) => {
                #[cfg(target_os = "freebsd")]
                self.digest.update(&bytes[..n]);
                Ok(n)
            }
            Err(error) => Err(error),
        }
    }
}

#[cfg(target_os = "freebsd")]
struct DigestWriter<'a> {
    file: &'a mut File,
    digest: &'a mut Hash256State,
}

#[cfg(target_os = "freebsd")]
impl Write for DigestWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.file.write(bytes)?;
        self.digest.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
#[derive(Debug)]
struct FenceError {
    stage: &'static str,
    cause: FenceCause,
}
#[derive(Debug)]
enum FenceCause {
    Native(io::Error),
    Extent {
        before: FileInfo,
        read_bytes: usize,
    },
    Metadata {
        before: FileInfo,
        after: FileInfo,
    },
    Named {
        held: FileInfo,
        observed_after_rejection: io::Result<EntryInfo>,
    },
}
impl fmt::Display for FenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "catalog {}: ", self.stage)?;
        match &self.cause {
            FenceCause::Native(error) => error.fmt(f),
            FenceCause::Extent { before, read_bytes } => {
                write!(
                    f,
                    "original read extent changed: before={before:?}, read_bytes={read_bytes}"
                )
            }
            FenceCause::Metadata { before, after } => write!(
                f,
                "original held metadata changed: identity={}, bytes={}, modified={}, changed={}, before={before:?}, after={after:?}",
                before.identity != after.identity,
                before.bytes != after.bytes,
                before.times.modified != after.times.modified,
                before.times.changed != after.times.changed,
            ),
            FenceCause::Named {
                held,
                observed_after_rejection,
            } => write!(
                f,
                "original name no longer selects held file: held={held:?}, observed_after_rejection={observed_after_rejection:?}"
            ),
        }
    }
}
impl std::error::Error for FenceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            FenceCause::Native(error) => Some(error),
            FenceCause::Named {
                observed_after_rejection: Err(error),
                ..
            } => Some(error),
            _ => None,
        }
    }
}
fn refusal(stage: &'static str, cause: FenceCause) -> Error {
    let kind = match &cause {
        FenceCause::Native(error) => error.kind(),
        _ => io::ErrorKind::InvalidData,
    };
    Error::Io(io::Error::new(kind, FenceError { stage, cause }))
}
fn observe<T>(stage: &'static str, result: io::Result<T>) -> Result<T, Error> {
    result.map_err(|error| refusal(stage, FenceCause::Native(error)))
}
fn publication_failure(error: publication::Failure) -> Error {
    failure(
        "atomic catalog commit",
        error.may_have_published,
        io::Error::new(error.cause.kind(), error),
        None,
    )
}
impl Image {
    pub(super) fn new(directory: &File) -> io::Result<Self> {
        Ok(Self {
            directory: Directory::from_file(directory)?,
            original: None,
            naming_sync: None,
        })
    }
    pub(super) fn read<T>(
        &mut self,
        decode: impl FnOnce(&mut dyn Read, usize) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        let file = match self.directory.open_file(OsStr::new(IMAGE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        observe("read access", filesystem::validate_readonly(&file))?;
        let info = observe("read file policy", private_data_file_info(&file))?;
        if info.bytes > MAX_IMAGE as u64 {
            return Err(Error::Binding("catalog image exceeds bound"));
        }
        let extent = info.bytes + 1;
        let mut input = ReadExtent {
            source: (&file).take(extent),
            failure: None,
            #[cfg(target_os = "freebsd")]
            digest: Hash256State::new(),
        };
        let decoded = decode(&mut input, info.bytes as usize);
        let drained = io::copy(&mut input, &mut io::sink());
        if let Some(error) = input.failure {
            return Err(error.into());
        }
        drained?;
        let read_bytes = extent - input.source.limit();
        if read_bytes != info.bytes {
            return Err(refusal(
                "read",
                FenceCause::Extent {
                    before: info,
                    read_bytes: read_bytes as usize,
                },
            ));
        }
        #[cfg(target_os = "freebsd")]
        let snapshot = observe(
            "read snapshot",
            PrivateFileSnapshot::with_sha256(info, input.digest.finish()).confirm_read(
                &self.directory,
                OsStr::new(IMAGE),
                &file,
            ),
        )?;
        #[cfg(not(target_os = "freebsd"))]
        let snapshot = {
            let after = observe("read file policy", private_data_file_info(&file))?;
            if after != info {
                return Err(refusal(
                    "read",
                    FenceCause::Metadata {
                        before: info,
                        after,
                    },
                ));
            }
            self.selected_name("read name", &file, info)?;
            PrivateFileSnapshot::new(info, &[])
        };
        let decoded = decoded?;
        self.original = Some(Original { file, snapshot });
        Ok(Some(decoded))
    }
    pub(super) fn selected(&self) -> Result<(), Error> {
        match &self.original {
            Some(original) => original
                .snapshot
                .verify_detailed(&self.directory, OsStr::new(IMAGE), &original.file)
                .map_err(|error| match error {
                    PrivateSnapshotError::Held(error) => {
                        refusal("selected file policy", FenceCause::Native(error))
                    }
                    PrivateSnapshotError::Metadata { before, after } => refusal(
                        "selected",
                        FenceCause::Metadata {
                            before,
                            after: *after,
                        },
                    ),
                    PrivateSnapshotError::Name { held, observed } => {
                        if let Err(error) = *observed {
                            refusal("selected name", FenceCause::Native(error))
                        } else {
                            refusal(
                                "selected name",
                                FenceCause::Named {
                                    held,
                                    observed_after_rejection: *observed,
                                },
                            )
                        }
                    }
                    PrivateSnapshotError::Readback(error) => {
                        refusal("selected readback", FenceCause::Native(error))
                    }
                })?,
            None => match self.directory.entry_info(OsStr::new(IMAGE)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
                Ok(_) => return Err(Error::Binding("unexpected catalog image")),
            },
        }
        Ok(())
    }
    #[cfg(not(target_os = "freebsd"))]
    fn selected_name(&self, stage: &'static str, file: &File, held: FileInfo) -> Result<(), Error> {
        if !observe(stage, self.directory.same_file(OsStr::new(IMAGE), file))? {
            // This later observation explains a rejected name; it cannot
            // override the original mismatch, even if the name changes again.
            return Err(refusal(
                stage,
                FenceCause::Named {
                    held,
                    observed_after_rejection: self.directory.entry_info(OsStr::new(IMAGE)),
                },
            ));
        }
        Ok(())
    }
    pub(super) fn recover_temp(&mut self) -> Result<(), Error> {
        self.selected()?;
        let file = match self.directory.open_file(OsStr::new(NEXT)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        private_data_file_info(&file)?;
        self.naming_sync = None;
        self.directory.remove_file(OsStr::new(NEXT), &file)?;
        self.naming_sync = Some(self.directory.sync()?);
        Ok(())
    }
    pub(super) fn write(
        &mut self,
        bytes: usize,
        encode: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> Result<(), Error> {
        self.selected()?;
        let mut file = self.directory.create_private_file(OsStr::new(NEXT))?;
        self.naming_sync = None;
        #[cfg(target_os = "freebsd")]
        let mut digest = Hash256State::new();
        let prepare = (|| -> io::Result<()> {
            private_data_file_info(&file)?;
            #[cfg(target_os = "freebsd")]
            let mut writer = DigestWriter {
                file: &mut file,
                digest: &mut digest,
            };
            #[cfg(not(target_os = "freebsd"))]
            let writer = &mut file;
            #[cfg(target_os = "freebsd")]
            let writer = &mut writer;
            encode(writer)
        })();
        if let Err(cause) = prepare {
            let cleanup = match self.directory.remove_file(OsStr::new(NEXT), &file) {
                Ok(()) => publication::Cleanup::Retired,
                Err(error) => publication::Cleanup::Failed(error),
            };
            return Err(publication_failure(publication::Failure {
                stage: "temporary-write-sync",
                cause,
                may_have_published: false,
                writer_close: filesystem::close(file).err(),
                cleanup,
            }));
        }
        let sealed = publication::seal(&self.directory, OsStr::new(NEXT), file, bytes as u64)
            .map_err(publication_failure)?;
        if let Err(original) = self.selected() {
            return Err(match sealed.discard() {
                Ok(()) => original,
                Err(cleanup) => Error::WithCleanup {
                    original: Box::new(original),
                    cleanup: Box::new(Error::Io(cleanup)),
                },
            });
        }
        // The native replacement may change names even when it fails. Its
        // read lease can close, but no cleanup or retry is authorized afterward.
        let (file, replaced) = sealed
            .replace(OsStr::new(IMAGE))
            .map_err(publication_failure)?;
        let info = (|| -> io::Result<FileInfo> {
            replaced?;
            self.naming_sync = Some(self.directory.sync()?);
            if !self.directory.same_file(OsStr::new(IMAGE), &file)? {
                return Err(io::Error::other("published catalog image changed"));
            }
            filesystem::validate_readonly(&file)?;
            private_data_file_info(&file)
        })()
        .map_err(|error| failure("atomic catalog commit", true, error, None))?;
        #[cfg(target_os = "freebsd")]
        let snapshot = PrivateFileSnapshot::with_sha256(info, digest.finish());
        #[cfg(not(target_os = "freebsd"))]
        let snapshot = PrivateFileSnapshot::new(info, &[]);
        self.original = Some(Original { file, snapshot });
        Ok(())
    }
    pub(super) fn create_version(&mut self, name: &OsStr) -> Result<Directory, Error> {
        let version = self.directory.create_private_directory(name)?;
        self.naming_sync = None;
        self.naming_sync = Some(self.directory.sync()?);
        Ok(version)
    }
    pub(super) fn open_version(&self, name: &OsStr) -> io::Result<Directory> {
        self.directory.open_directory(name)
    }
    pub(super) fn selects_version(&self, name: &OsStr, version: &Directory) -> io::Result<bool> {
        self.directory.same_directory(name, version)
    }
    pub(super) fn verify_version_names(
        &self,
        version_limit: usize,
        known: impl Fn(u64) -> bool,
    ) -> Result<(), Error> {
        // Reject a directory from a newer image before interpreting a
        // Preparing row or reusing an ID. Enumeration retains no name table.
        const STATE_FILES: [&str; 4] = [".lock", "records.wal", IMAGE, NEXT];
        let limit = version_limit.saturating_add(STATE_FILES.len());
        for (index, entry) in self.directory.entries()?.enumerate() {
            let entry = entry?;
            if index >= limit {
                return Err(Error::Binding("auto-share state name bound exhausted"));
            }
            let name = entry
                .to_str()
                .ok_or(Error::Binding("foreign auto-share state name"))?;
            if STATE_FILES.contains(&name) {
                continue;
            }
            let id = name
                .strip_prefix("version-")
                .filter(|suffix| suffix.len() == 16)
                .and_then(|suffix| u64::from_str_radix(suffix, 16).ok())
                .filter(|id| super::relative(*id).as_os_str() == entry)
                .filter(|id| known(*id));
            if id.is_none() {
                return Err(Error::Binding(
                    "version directory has no original catalog row",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn directory_sync(&self) -> Option<DirectorySync> {
        self.naming_sync
    }
}

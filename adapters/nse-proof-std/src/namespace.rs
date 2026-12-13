//! Original directory, persistent writer lock and anchored proof publication.
use gnunet_native::{
    DirectorySync, entropy,
    filesystem::{
        BoundDirectory, EntryInfo, SnapshotStream, WriterNamespace, file_info, private_parents,
    },
};
use std::{
    ffi::{OsStr, OsString},
    fmt::Write,
    fs::File,
    io::{self, Read, Seek},
    path::Path,
};
pub(super) struct Namespace {
    writer: WriterNamespace,
    name: OsString,
}
impl Namespace {
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NSE proof path has no filename",
                )
            })?
            .to_owned();
        private_parents(path)?;
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut guard_name = name.clone();
        guard_name.push(".nse-lock");
        let writer = BoundDirectory::open(parent)?.lock_writer(guard_name)?;
        Ok(Self { writer, name })
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.writer.verify()
    }
    pub(super) fn read_proof(&self, mut file: &File) -> io::Result<[u8; 8]> {
        self.verify()?;
        let directory = self.writer.directory();
        if !directory.same_file(&self.name, file)? {
            return Err(io::Error::other("original NSE proof name changed"));
        }
        let before = match file_info(file)? {
            EntryInfo::File(info) if info.bytes == 8 => info,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "NSE proof must be an exact ordinary raw8 file",
                ));
            }
        };
        file.rewind()?;
        let mut input = SnapshotStream::new(file);
        let mut bytes = [0; 8];
        input.read_exact(&mut bytes)?;
        if input.read(&mut [0])? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "NSE proof grew during read",
            ));
        }
        self.verify()?;
        input
            .finish()
            .confirm_regular_read(directory, &self.name, file, before)?;
        Ok(bytes)
    }
    pub(super) fn sync(&self) -> io::Result<DirectorySync> {
        self.verify()?;
        let barrier = self.writer.directory().sync()?;
        self.verify()?;
        Ok(barrier)
    }
    pub(super) fn open_proof(&self) -> io::Result<File> {
        self.writer.directory().open_file(&self.name)
    }
    pub(super) fn staging(&self, name: &mut OsString) -> io::Result<File> {
        let mut nonce = [0; 16];
        entropy::fill(&mut nonce)?;
        name.clear();
        name.try_reserve_exact(self.name.len() + ".new-".len() + 2 * nonce.len())
            .map_err(io::Error::other)?;
        name.push(&self.name);
        write!(name, ".new-{:032x}", u128::from_be_bytes(nonce)).map_err(io::Error::other)?;
        self.writer.directory().create_private_file(name)
    }
    pub(super) fn publish(&self, name: &OsStr, original: &File) -> io::Result<()> {
        self.writer
            .directory()
            .replace_file(name, original, &self.name)
    }
    pub(super) fn discard(&self, name: &OsStr, original: &File) -> io::Result<()> {
        match self.writer.directory().remove_file(name, original) {
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}

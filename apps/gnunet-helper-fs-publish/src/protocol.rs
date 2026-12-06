use gnunet_fs_host::extraction::PublishHelperEvent;
use gnunet_wire::official::{HEADER_LEN, MessageHeader, MessageType, message_type as ty};
use std::{
    ffi::OsStr,
    fs::File,
    io::{self, IoSlice, Write},
    path::Path,
};

pub(crate) struct Output {
    writer: File,
    failed: bool,
}

impl Output {
    pub(crate) const fn new(writer: File) -> Self {
        Self {
            writer,
            failed: false,
        }
    }

    pub(crate) fn event(&mut self, event: PublishHelperEvent<'_>) -> io::Result<()> {
        use PublishHelperEvent as Event;
        match event {
            Event::File(path) => self.path(ty::FS_PUBLISH_HELPER_PROGRESS_FILE, path, &[]),
            Event::EnterDirectory(path) => {
                self.path(ty::FS_PUBLISH_HELPER_PROGRESS_DIRECTORY, path, &[])
            }
            Event::LeaveDirectory => self.message(
                ty::FS_PUBLISH_HELPER_PROGRESS_DIRECTORY,
                [b"..\0", &[], &[]],
            ),
            Event::SkipFile(path) => self.path(ty::FS_PUBLISH_HELPER_SKIP_FILE, path, &[]),
            Event::CountingDone => self.empty(ty::FS_PUBLISH_HELPER_COUNTING_DONE),
            Event::Metadata { path, metadata } => {
                self.path(ty::FS_PUBLISH_HELPER_META_DATA, path, metadata)
            }
            Event::Finished => self.empty(ty::FS_PUBLISH_HELPER_FINISHED),
        }
    }

    pub(crate) fn report_error(&mut self) {
        // A failed native write may have left a partial frame. Appending any
        // bytes would make the next header part of that earlier payload.
        if !self.failed {
            let _report = self.empty(ty::FS_PUBLISH_HELPER_ERROR);
        }
    }

    fn path(&mut self, kind: MessageType, path: &Path, suffix: &[u8]) -> io::Result<()> {
        self.message(kind, [c_bytes(path.as_os_str())?, b"\0", suffix])
    }

    fn empty(&mut self, kind: MessageType) -> io::Result<()> {
        self.message(kind, [&[]; 3])
    }

    fn message(&mut self, kind: MessageType, payload: [&[u8]; 3]) -> io::Result<()> {
        let length = payload
            .iter()
            .try_fold(0_usize, |total, bytes| total.checked_add(bytes.len()))
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut header = [0; HEADER_LEN];
        let _encoded = MessageHeader::new(kind, length)
            .and_then(|value| value.encode(&mut header))
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let [first, second, third] = payload;
        let mut parts = [
            IoSlice::new(&header),
            IoSlice::new(first),
            IoSlice::new(second),
            IoSlice::new(third),
        ];
        let result = write_all(&mut self.writer, &mut parts);
        self.failed |= result.is_err();
        result
    }
}

fn write_all(writer: &mut File, mut parts: &mut [IoSlice<'_>]) -> io::Result<()> {
    while !parts.is_empty() {
        match writer.write_vectored(parts) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => IoSlice::advance_slices(&mut parts, count),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(crate) fn c_bytes(value: &OsStr) -> io::Result<&[u8]> {
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        value.as_bytes()
    };
    #[cfg(not(unix))]
    let bytes = value.to_str().ok_or(io::ErrorKind::InvalidData)?.as_bytes();
    if bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "embedded NUL"));
    }
    Ok(bytes)
}

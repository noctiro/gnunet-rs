//! Exclusive sibling selection for configuration writes.

use crate::{Error, io_error};
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(super) fn create(
    destination: &Path,
    next: &AtomicU64,
    mut create_new: impl FnMut(&Path) -> io::Result<File>,
) -> Result<(PathBuf, File), Error> {
    let target = destination.file_name().ok_or(Error::InvalidInput)?;
    // A crashed writer or an incomplete Windows publication can leave an
    // occupied name, including after the OS reuses a process ID.
    let mut attempts = 16;
    loop {
        let serial = next.fetch_add(1, Ordering::Relaxed);
        let name = format!(".gnunet-config-{}-{serial}.tmp", std::process::id());
        if target.eq_ignore_ascii_case(&name) {
            continue;
        }
        let path = destination.with_file_name(name);
        attempts -= 1;
        match create_new(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempts != 0 => {}
            Err(error) => return Err(io_error(&path, error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    #[test]
    fn occupied_name_and_destination_are_skipped_before_acquiring_the_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _cleanup = fs::remove_dir_all(&self.0);
            }
        }
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("gnunet-config-staging-test-{pid}"));
        fs::create_dir(&path)?;
        let directory = Scratch(path);
        let occupied = directory.0.join(format!(".gnunet-config-{pid}-1.tmp"));
        fs::write(&occupied, b"retained recovery bytes")?;
        let destination = directory.0.join(format!(".GNUNET-CONFIG-{pid}-2.TMP"));
        let (stage, mut writer) = create(&destination, &AtomicU64::new(1), |path| {
            File::create_new(path)
        })?;
        writer.write_all(b"prepared replacement")?;
        drop(writer);
        assert_eq!(
            stage,
            directory.0.join(format!(".gnunet-config-{pid}-3.tmp"))
        );
        assert!(!destination.try_exists()?);
        assert_eq!(fs::read(&stage)?, b"prepared replacement");
        assert_eq!(fs::read(&occupied)?, b"retained recovery bytes");
        Ok(())
    }
}

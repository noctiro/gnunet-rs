//! A single open-file-description lock for each managed network namespace.

use gnunet_native::{
    filesystem::{Directory, validate_private_file},
    linux_namespace::NetworkNamespace,
};
use nix::{
    errno::Errno,
    fcntl::{FcntlArg, OFlag, fcntl, openat},
    sys::stat::Mode,
};
use std::{fs::File, io, path::Path, process::Command, sync::Arc};

#[derive(Clone)]
pub(super) struct Lease {
    file: Arc<File>,
    namespace: NetworkNamespace,
}

impl Lease {
    pub(super) fn acquire() -> io::Result<Self> {
        let namespace = NetworkNamespace::current()?;
        let run = Directory::open(Path::new("/run"))?;
        run.validate_namespace()?;
        let file = File::from(openat(
            run.as_file(),
            "gnunet-dns-rust.lock",
            OFlag::O_RDWR
                | OFlag::O_CREAT
                | OFlag::O_NOFOLLOW
                | OFlag::O_NONBLOCK
                | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )?);
        validate_private_file(&file)?;
        let offset = libc::off_t::try_from(namespace.cookie().get())
            .map_err(|error| io::Error::new(io::ErrorKind::Unsupported, error))?;
        lock(&file, offset)?;
        Ok(Self {
            file: Arc::new(file),
            namespace,
        })
    }

    pub(super) const fn namespace(&self) -> NetworkNamespace {
        self.namespace
    }

    pub(super) fn inherit(&self, command: &mut Command) -> io::Result<()> {
        gnunet_native::process::inherit_file(command, &self.file)
    }

    #[cfg(test)]
    pub(super) fn fixture() -> io::Result<Self> {
        use nix::sys::memfd::{MFdFlags, memfd_create};
        let file = File::from(memfd_create(c"dns-routing-lease", MFdFlags::MFD_CLOEXEC)?);
        lock(&file, 0)?;
        Ok(Self {
            file: Arc::new(file),
            namespace: NetworkNamespace::current()?,
        })
    }
}

fn lock(file: &File, offset: libc::off_t) -> io::Result<()> {
    // The cookie selects a byte range; the file needs no stored bytes and
    // is never unlinked. Distinct network namespaces can share one inode.
    let range = libc::flock {
        l_type: libc::F_WRLCK as _,
        l_whence: libc::SEEK_SET as _,
        l_start: offset,
        l_len: 1,
        l_pid: 0,
    };
    match fcntl(file, FcntlArg::F_OFD_SETLK(&range)) {
        Ok(_) => Ok(()),
        Err(Errno::EAGAIN | Errno::EACCES) => Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "another DNS helper owns routing in this network namespace",
        )),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::sys::memfd::{MFdFlags, memfd_create};
    use std::{fs::OpenOptions, os::fd::AsRawFd, process::Stdio};

    #[test]
    fn independent_openers_only_conflict_in_the_same_range() -> io::Result<()> {
        let file = File::from(memfd_create(c"dns-routing-lease", MFdFlags::MFD_CLOEXEC)?);
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let open = || OpenOptions::new().read(true).write(true).open(&path);
        let first = open()?;
        let second = open()?;
        lock(&first, 7)?;
        lock(&second, 8)?;
        for range in [7, 8] {
            if !matches!(lock(&open()?, range), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return Err(io::Error::other(
                    "competing opener acquired an occupied range",
                ));
            }
        }
        drop(first);
        let reacquired = open()?;
        lock(&reacquired, 7)?;
        if !matches!(lock(&open()?, 8), Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
            return Err(io::Error::other(
                "dropping the first lease disturbed the other range",
            ));
        }
        drop(second);
        Ok(())
    }

    #[test]
    fn executing_child_retains_the_range_after_the_parent_drops_its_lease() -> io::Result<()> {
        let file = File::from(memfd_create(c"dns-routing-child", MFdFlags::MFD_CLOEXEC)?);
        let competitor = OpenOptions::new()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
        lock(&file, 7)?;
        let lease = Lease {
            file: Arc::new(file),
            namespace: NetworkNamespace::current()?,
        };
        // The shell waits on its own stdin; no privileged tool or socket is used.
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "read -r line || :"])
            .env_clear()
            .stdin(Stdio::piped());
        lease.inherit(&mut command)?;
        let mut child = command.spawn()?;
        drop(command);
        drop(lease);
        let while_running = lock(&competitor, 7);
        let status = child.wait()?; // Closes the parent's stdin pipe before waiting.
        if !status.success()
            || !matches!(while_running, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        {
            return Err(io::Error::other("child did not retain the original range"));
        }
        lock(&competitor, 7)
    }
}

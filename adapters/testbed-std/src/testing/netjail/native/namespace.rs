//! Private TESTING namespace creation and joined worker entry.
use gnunet_native::linux_namespace::NamespaceLease;
use nix::{
    sched::{CloneFlags, setns, unshare},
    unistd::{getegid, geteuid, getgid, getuid},
};
use std::{
    fs, io,
    os::fd::{AsFd, BorrowedFd},
    thread,
};

/// An original, newly created network namespace for a TESTING fixture.
/// Only private namespace leases can authorize native topology mutations.
#[derive(Debug)]
pub struct PrivateNetworkNamespace(NamespaceLease);

impl PrivateNetworkNamespace {
    /// Create a fresh namespace within the current user namespace on a joined
    /// worker. The caller keeps its own network namespace.
    ///
    /// # Errors
    /// Preserves worker start, capability, namespace creation and descriptor errors.
    pub fn create() -> io::Result<Self> {
        on_worker(|| {
            unshare(CloneFlags::CLONE_NEWNET)?;
            NamespaceLease::current().map(Self)
        })
    }

    /// Run `work` in the original private namespace on a joined worker.
    /// New sockets and subprocesses inherit this network namespace.
    ///
    /// # Errors
    /// Preserves worker start and namespace-entry errors. `work` runs only
    /// after entry succeeds. A worker panic is returned as an I/O error.
    pub fn with_worker<T: Send>(
        &self,
        work: impl FnOnce() -> io::Result<T> + Send,
    ) -> io::Result<T> {
        on_worker(|| {
            setns(self, CloneFlags::CLONE_NEWNET)?;
            work()
        })
    }
}

impl AsFd for PrivateNetworkNamespace {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

/// Enter a fresh user namespace mapping only the launcher's current user and
/// primary group. Call in a dedicated launcher before starting any threads.
/// The kernel enforces the single-thread requirement for this transition.
///
/// # Errors
/// Preserves the kernel's namespace and mapping errors. A failure after the
/// namespace transition may leave mappings incomplete. The launcher should
/// report the failure and exit its original process.
pub fn enter_fixture_user_namespace() -> io::Result<()> {
    let user = getuid();
    let group = getgid();
    if user != geteuid() || group != getegid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "netjail user namespace requires matching real and effective identities",
        ));
    }
    unshare(CloneFlags::CLONE_NEWUSER)?;
    fs::write("/proc/self/setgroups", b"deny\n")?;
    fs::write("/proc/self/uid_map", format!("0 {user} 1\n"))?;
    fs::write("/proc/self/gid_map", format!("0 {group} 1\n"))?;
    Ok(())
}

fn on_worker<T: Send>(work: impl FnOnce() -> io::Result<T> + Send) -> io::Result<T> {
    thread::scope(|scope| {
        thread::Builder::new()
            .spawn_scoped(scope, work)?
            .join()
            .map_err(|_| io::Error::other("network namespace worker panicked"))?
    })
}

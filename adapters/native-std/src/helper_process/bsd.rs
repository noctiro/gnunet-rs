//! Permanent credential reduction and original parent supervision.
use std::io;
/// Receipt of the actual permanent ID transition. Real UID zero remains root;
/// this type never represents that case as an unprivileged ordinary caller.
#[derive(Clone, Copy, Debug)]
pub struct Dropped {
    uid: u32,
    gid: u32,
}
impl Dropped {
    /// Original real UID, now also effective and saved UID.
    pub const fn uid(self) -> u32 {
        self.uid
    }
    /// Original real GID, now also effective and saved GID.
    pub const fn gid(self) -> u32 {
        self.gid
    }
    /// Linux ambient capabilities do not exist on these platforms. False does
    /// not claim that a Linux capability syscall ran or that real UID0 ceased.
    pub const fn ambient_supported(self) -> bool {
        false
    }
}

/// Permanently set real/effective/saved IDs to the invoking real UID/GID. An
/// effective-root helper first clears supplementary groups. No username, NSS,
/// environment or file lookup occurs. Call once before input, configuration,
/// output ownership or additional threads. Partial failure is terminal: close
/// captured descriptors and exit rather than processing helper input.
#[expect(
    unsafe_code,
    reason = "target credential syscalls affect only this dedicated single-threaded helper; scalar IDs come from the same process and checked out-pointers address live scalars"
)]
pub fn drop_to_real_ids() -> io::Result<Dropped> {
    // SAFETY: these current-process identity queries take no pointers.
    let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
    if euid == 0 {
        // SAFETY: zero groups permits a null array. This helper deliberately
        // removes supplementary privilege before dropping its effective root ID.
        if unsafe { libc::setgroups(0, std::ptr::null()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Darwin setre{g,u}id with both IDs specified equal replaces the saved
        // ID when it differs, including a set-ID invocation by an ordinary UID.
        // Drop group privilege before the UID that authorizes that transition.
        // SAFETY: original real GID is a valid target; no pointers are passed.
        if unsafe { libc::setregid(gid, gid) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: original real UID is a valid target; no pointers are passed.
        if unsafe { libc::setreuid(uid, uid) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "freebsd")]
    {
        // SAFETY: all three group IDs deliberately become the original real GID.
        if unsafe { libc::setresgid(gid, gid, gid) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: all three user IDs deliberately become the original real UID.
        if unsafe { libc::setresuid(uid, uid, uid) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let (mut ru, mut eu, mut su, mut rg, mut eg, mut sg) = (0, 0, 0, 0, 0, 0);
        // SAFETY: the outputs are distinct live, aligned target uid_t scalars;
        // successful getresuid initializes each before inspection.
        if unsafe { libc::getresuid(&mut ru, &mut eu, &mut su) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: same invariant for the three target gid_t outputs.
        if unsafe { libc::getresgid(&mut rg, &mut eg, &mut sg) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if [ru, eu, su] != [uid; 3] || [rg, eg, sg] != [gid; 3] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "helper saved IDs did not become the original real IDs",
            ));
        }
    }
    // Darwin has no getresuid/getresgid syscall. Saved-ID replacement above
    // relies on its actual setreuid/setregid contract; verify exposed IDs too.
    // SAFETY: identity queries take no pointers and do not change credentials.
    let actual = unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
        )
    };
    if actual != (uid, uid, gid, gid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper real/effective ID transition did not persist",
        ));
    }
    Ok(Dropped { uid, gid })
}

/// Check the original launching parent after the credential transition. Darwin
/// and FreeBSD use the runner's bounded periodic exact-parent checks; this call
/// does not claim to install Linux PDEATHSIG or an asynchronous death signal.
#[expect(
    unsafe_code,
    reason = "getppid only queries this current process and takes no pointers"
)]
pub fn watch_parent(original: i32) -> io::Result<bool> {
    // SAFETY: getppid has no ownership or pointer parameters.
    Ok(original > 1 && unsafe { libc::getppid() } == original)
}

//! Permanent credential reduction and original parent supervision.
use std::io;
use std::mem::size_of;
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}
const _: () = assert!(size_of::<CapHeader>() == 8 && size_of::<CapData>() == 12);
/// Actual permanent credential/capability-drop receipt. A real root caller still
/// has UID0; this report does not falsely describe that case as an ordinary UID.
#[derive(Clone, Copy, Debug)]
pub struct Dropped {
    uid: u32,
    gid: u32,
    ambient_supported: bool,
}
impl Dropped {
    /// Actual real/res/effective UID after the transition.
    pub const fn uid(self) -> u32 {
        self.uid
    }
    /// Actual real/res/effective GID after the transition.
    pub const fn gid(self) -> u32 {
        self.gid
    }
    /// Whether ambient-capability CLEAR_ALL was supported and succeeded.
    pub const fn ambient_supported(self) -> bool {
        self.ambient_supported
    }
}
/// Irreversibly reduce to the real invoking IDs, clear supplementary groups when
/// effective-root, clear all three capability sets and ambient capabilities, and
/// enable no_new_privs. No username/NSS/env/config/file lookup occurs. Call once
/// in a single-threaded helper before untrusted input or any other native owner.
#[expect(
    unsafe_code,
    reason = "Fixed Linux credential/prctl/UAPI capset calls touch only current-process IDs and correctly laid-out caller-owned scalar buffers"
)]
pub fn drop_to_real_ids() -> io::Result<Dropped> {
    // SAFETY: identity queries have no pointer/ownership arguments.
    let (uid, gid, euid) = unsafe { (libc::getuid(), libc::getgid(), libc::geteuid()) };
    // SAFETY: prctl's remaining variadic integer arguments are provided as c_ulong.
    if unsafe {
        libc::prctl(
            libc::PR_SET_KEEPCAPS,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if euid == 0 {
        // SAFETY: zero count explicitly permits a null gid array; current helper owns
        // this single-threaded process and intentionally removes supplementary groups.
        if unsafe { libc::setgroups(0, std::ptr::null()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: real IDs came from the same current process, no pointers are passed.
    if unsafe { libc::setresgid(gid, gid, gid) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: all saved/effective IDs are permanently replaced with the real UID.
    if unsafe { libc::setresuid(uid, uid, uid) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // Linux UAPI capability.h v3 is u32 version + s32 pid, followed by two
    // {u32 effective,u32 permitted,u32 inheritable} words for the current task.
    let header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: syscall number comes from target libc, header/data have the exact
    // Linux v3 C representation, fixed initialized lengths, and live stack storage.
    if unsafe {
        libc::syscall(
            libc::SYS_capset,
            &header as *const CapHeader,
            &data as *const [CapData; 2],
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL has integer-only arguments for current task.
    let ambient = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    let ambient_supported = if ambient < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINVAL) {
            false
        } else {
            return Err(error);
        }
    } else {
        true
    };
    // SAFETY: fixed no_new_privs request, current task only, no pointer arguments.
    if unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let (mut ru, mut eu, mut su, mut rg, mut eg, mut sg) = (0, 0, 0, 0, 0, 0);
    // SAFETY: each out pointer addresses a live correctly typed scalar of sufficient
    // size; successful calls initialize all outputs before they are inspected.
    if unsafe { libc::getresuid(&mut ru, &mut eu, &mut su) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: same argument/lifetime guarantees for the GID output scalars.
    if unsafe { libc::getresgid(&mut rg, &mut eg, &mut sg) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if [ru, eu, su] != [uid; 3] || [rg, eg, sg] != [gid; 3] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "helper credential transition did not persist",
        ));
    }
    Ok(Dropped {
        uid,
        gid,
        ambient_supported,
    })
}
/// Bind this dedicated helper to its observed original launching parent after
/// the credential drop (Linux clears PDEATHSIG on a set-ID transition). Recheck
/// the same parent immediately so an intervening parent death cannot be retagged.
#[expect(
    unsafe_code,
    reason = "PR_SET_PDEATHSIG takes a constant signal number and no pointers; the following getppid only queries this task"
)]
pub fn watch_parent(original: i32) -> io::Result<bool> {
    // SAFETY: integer-only prctl affects this single-threaded helper task; SIGTERM
    // is handled by its later process-local owner or has the kernel default action.
    if unsafe {
        libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGTERM as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getppid has no pointer or ownership parameters.
    Ok(original > 1 && unsafe { libc::getppid() } == original)
}

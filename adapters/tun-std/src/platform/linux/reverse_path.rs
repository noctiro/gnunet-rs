//! Qualify and configure the original Linux TUN's IPv4 reverse-path check.

use super::verify;
use crate::Info;
use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
use std::{
    fs::{File, Metadata, OpenOptions},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path},
};

const CONFIG: &str = "/proc/sys/net/ipv4/conf";
const SETTING: &str = "rp_filter";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Mode {
    Disabled,
    Strict,
    Loose,
}

impl Mode {
    fn decode(bytes: &[u8]) -> io::Result<Self> {
        match bytes.strip_suffix(b"\n").unwrap_or(bytes) {
            b"0" => Ok(Self::Disabled),
            b"1" => Ok(Self::Strict),
            b"2" => Ok(Self::Loose),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Linux rp_filter",
            )),
        }
    }

    fn read(file: &File) -> io::Result<Self> {
        // Every supported value is one digit and an optional newline. An
        // additional byte is enough to reject an unsupported value.
        let mut buf = [0; 3];
        let len = file.read_at(&mut buf, 0)?;
        Self::decode(&buf[..len])
    }
}

fn interface_component(name: &str) -> io::Result<&std::ffi::OsStr> {
    let mut components = Path::new(name).components();
    if let (Some(Component::Normal(component)), None) = (components.next(), components.next())
        && component == name
        && !matches!(name, "all" | "default")
    {
        return Ok(component);
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid rp_filter interface selector",
    ))
}

fn control(path: &Path, writable: bool) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(writable)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if fstatfs(&file)?.filesystem_type() != PROC_SUPER_MAGIC || !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "rp_filter requires a procfs sysctl",
        ));
    }
    Ok(file)
}

fn namespace(tun: &OwnedFd) -> io::Result<File> {
    #[expect(
        unsafe_code,
        reason = "TUNGETDEVNETNS returns an owned network namespace descriptor"
    )]
    // SAFETY: Linux takes no argument for TUNGETDEVNETNS. A nonnegative result
    // is a newly opened CLOEXEC namespace descriptor, transferred here once.
    unsafe {
        let fd = libc::ioctl(tun.as_raw_fd(), libc::TUNGETDEVNETNS);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd).into())
    }
}

fn verify_original(tun: &OwnedFd, expected: &Info) -> io::Result<()> {
    let actual = namespace(tun)?.metadata()?;
    let current = File::open("/proc/thread-self/ns/net")?.metadata()?;
    if !same_object(&actual, &current) {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "original TUN moved to another network namespace",
        ));
    }
    let actual = verify(tun)?;
    if actual.name != expected.name
        || actual.index != expected.index
        || actual.mode != expected.mode
    {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "original TUN moved or changed",
        ));
    }
    Ok(())
}

fn same_object(a: &Metadata, b: &Metadata) -> bool {
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

pub(crate) fn allow_asymmetric_ipv4(tun: &OwnedFd, expected: &Info) -> io::Result<()> {
    let component = interface_component(&expected.name)?;
    let base = Path::new(CONFIG);
    verify_original(tun, expected)?;
    let path = base.join(component).join(SETTING);
    let (device, write_error) = match control(&path, true) {
        Ok(device) => (device, None),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            (control(&path, false)?, Some(error))
        }
        Err(error) => return Err(error),
    };
    let all = control(&base.join("all").join(SETTING), false)?;
    verify_original(tun, expected)?;
    allow_asymmetric_on(&device, Mode::read(&all)?, write_error)?;
    verify_original(tun, expected)
}

fn allow_asymmetric_on(
    device: &File,
    namespace: Mode,
    write_error: Option<io::Error>,
) -> io::Result<()> {
    // Linux uses max(conf/all, conf/<interface>). Loose on this TUN overrides
    // a strict namespace policy without weakening checks on the other links.
    if Mode::read(device)?.max(namespace) != Mode::Strict {
        return Ok(());
    }
    if let Some(error) = write_error {
        return Err(error);
    }
    // An open procfs file addresses the selected sysctl table entry;
    // the same name on a replacement interface does not receive this write.
    if device.write_at(b"2\n", 0)? != 2 || Mode::read(device)? != Mode::Loose {
        return Err(io::Error::other(
            "original TUN rp_filter write not observed",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_rp_filter_is_not_a_device_selector() {
        assert_eq!(
            interface_component("gnunet-dns").ok(),
            Some("gnunet-dns".as_ref())
        );
        for invalid in ["all", "default", ".", "..", "../all", "tun0/", "/tun0", ""] {
            assert!(
                interface_component(invalid).is_err(),
                "accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn strict_namespace_can_be_overridden_only_with_a_writable_link() -> io::Result<()> {
        use nix::sys::memfd::{MFdFlags, memfd_create};

        let device = File::from(memfd_create(c"rp_filter", MFdFlags::MFD_CLOEXEC)?);
        assert_eq!(device.write_at(b"0\n", 0)?, 2);
        let read_only = || Some(io::ErrorKind::ReadOnlyFilesystem.into());
        allow_asymmetric_on(&device, Mode::Disabled, read_only())?;
        assert_eq!(Mode::read(&device)?, Mode::Disabled);
        assert!(matches!(
            allow_asymmetric_on(&device, Mode::Strict, read_only()),
            Err(error) if error.kind() == io::ErrorKind::ReadOnlyFilesystem
        ));
        assert_eq!(Mode::read(&device)?, Mode::Disabled);
        allow_asymmetric_on(&device, Mode::Strict, None)?;
        assert_eq!(Mode::read(&device)?, Mode::Loose);
        allow_asymmetric_on(&device, Mode::Strict, read_only())?;
        Ok(())
    }

    #[test]
    fn unknown_rp_filter_values_are_rejected() {
        for invalid in [b"".as_slice(), b"-1", b"3", b"00\n", b"2\n\n"] {
            assert!(Mode::decode(invalid).is_err());
        }
    }
}

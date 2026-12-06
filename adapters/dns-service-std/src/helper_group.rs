//! Verify the original Linux daemon/helper interception-exemption identity.
use std::io;

pub(super) fn check(pid: u32) -> io::Result<()> {
    use std::io::Read;
    // Spawn's caller uses its original post-exec child PID; the helper uses
    // getppid() before any privileged configuration. Neither process changes GID.
    let path = format!("/proc/{pid}/status");
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(16385)
        .map_err(|_| io::Error::other("DNS helper credential observation allocation"))?;
    std::fs::File::open(path)?
        .take(16385)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 16384 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS helper credential status bound",
        ));
    }
    let line = bytes
        .split(|b| *b == b'\n')
        .find(|line| line.starts_with(b"Gid:"))
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "DNS helper actual GID absent")
        })?;
    let effective = line
        .split(|b| b.is_ascii_whitespace())
        .filter(|v| !v.is_empty())
        .nth(2)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS helper actual effective GID absent",
            )
        })?;
    let effective = std::str::from_utf8(effective)
        .ok()
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "DNS helper actual effective GID malformed",
            )
        })?;
    if effective != nix::unistd::getegid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DNS daemon/helper effective GIDs differ; upstream DNS would be intercepted recursively",
        ));
    }
    Ok(())
}

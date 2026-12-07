//! Dedicated Linux privileged helpers with official type185/PI framing.
//! This library owns no service, cryptography, async runtime or legacy FFI.
#![deny(unsafe_code)]
#[cfg(target_os = "linux")]
mod commands;
mod failure;
#[cfg(target_os = "linux")]
mod native;
#[cfg(target_os = "linux")]
mod options;
#[cfg(target_os = "linux")]
mod pump;
pub use failure::Failure;
/// The selected installed argument contract, not a privilege or readiness proof.
#[derive(Clone, Copy, Debug)]
pub enum Profile {
    /// Five positional arguments: TUN, IPv6, prefix, IPv4, mask.
    Vpn,
    /// Six positional arguments: TUN, egress, IPv6, prefix, IPv4, mask.
    Exit,
}
/// Run only in a dedicated, fresh, single-threaded helper process. All actual
/// configuration precedes permanent credential reduction and packet pumping.
/// Exit0 is controlled local termination, never a remote or kernel delivery ACK.
///
/// # Safety
/// Call exactly once from the entry of a dedicated, fresh, single-threaded
/// helper process. Any open fd0/fd1 must be the original inherited streams with
/// no other Rust owner, borrow or stdio use. This call takes their ownership and
/// may close them even on error; the caller must treat those streams as consumed.
#[expect(
    unsafe_code,
    reason = "The public boundary explicitly requires exclusive original inherited stdio ownership before private FromRawFd adoption"
)]
#[expect(
    clippy::result_large_err,
    reason = "Keep bounded original and independent native causes inline in this privileged process"
)]
pub unsafe fn run(profile: Profile) -> Result<(), Failure> {
    #[cfg(target_os = "linux")]
    {
        run_linux(profile)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use failure::{Cause, Cleanup, Report};
        let _profile = profile;
        Err(Failure::new(
            Cause::invalid("platform", "Linux TUN ABI required"),
            Cleanup::default(),
            Report::default(),
            1,
        ))
    }
}
/// Attempt one bounded terminal diagnostic after the real drop attempt. Packet
/// bytes never enter this diagnostic or the helper stdout framing stream.
pub fn diagnostic(error: &Failure) {
    #[cfg(target_os = "linux")]
    {
        native::diagnostic(error);
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Write;
        let _written = writeln!(std::io::stderr().lock(), "gnunet-tun-helper: {error}");
    }
}
#[cfg(target_os = "linux")]
#[expect(
    clippy::result_large_err,
    reason = "Bounded by-value errors retain original and independent close causes without a fallible error-path heap allocation in this privileged helper"
)]
fn run_linux(profile: Profile) -> Result<(), failure::Failure> {
    use failure::{Cause, Cleanup, Report};
    use gnunet_native::helper_process::{self, Signals};
    let mut cleanup = Cleanup::default();
    // The inherited streams are captured once before any native open can reuse
    // a closed standard number. This helper never creates Rust stdin/stdout owners.
    let (streams, mut result) = match native::Streams::capture() {
        Ok(streams) => (Some(streams), Ok(())),
        Err(cause) => (None, Err(Cause::new("stdio capture", cause))),
    };
    let parent = native::parent();
    // A single signal owner spans setup and pumping. In particular a stop seen
    // during privileged child cleanup is never reset by a second installation.
    let mut signals = None;
    let mut tun = None;
    if result.is_ok() {
        match Signals::install() {
            Ok(owner) => {
                match setup_tun(profile, parent, &owner, &mut cleanup) {
                    Ok(created) => tun = Some(created),
                    Err(cause) => result = Err(cause),
                }
                signals = Some(owner);
            }
            Err(cause) => result = Err(Cause::new("signal install", cause)),
        }
    }
    // The official order requires real TUN/address/link configuration first.
    // Every error path still attempts permanent reduction before diagnostics.
    let credential_drop = helper_process::drop_to_real_ids().map(|_| ());
    let code = if credential_drop.is_err() { 2 } else { 1 };
    result = cleanup.after(result, "credential drop", credential_drop);
    let mut report = Report::default();
    if result.is_ok() {
        match helper_process::watch_parent(parent) {
            Ok(false) => report.stopped = Some("original parent retired"),
            Err(cause) => result = Err(Cause::new("parent lifetime", cause)),
            Ok(true) => {
                if let (Some(tun), Some(streams), Some(signals)) = (&tun, &streams, &signals) {
                    result = pump::run(tun, streams, signals, parent, &mut report);
                }
            }
        }
    }
    if let Some(original) = tun {
        result = cleanup.after(result, "original TUN close", native::close(original.fd));
    }
    if let Some(original) = streams {
        result = cleanup.after(
            result,
            "original stdin close",
            native::close(original.input),
        );
        result = cleanup.after(
            result,
            "original stdout close",
            native::close(original.output),
        );
    }
    if let Some(signals) = &mut signals {
        result = cleanup.after(result, "signal restore", signals.restore());
    }
    result.map_err(|cause| Failure::new(cause, cleanup, report, code))
}

#[cfg(target_os = "linux")]
fn setup_tun(
    profile: Profile,
    parent: i32,
    signals: &gnunet_native::helper_process::Signals,
    cleanup: &mut failure::Cleanup,
) -> Result<native::Tun, failure::Cause> {
    let options = options::Options::parse(profile)?;
    commands::configure(&options, parent, signals, cleanup)?;
    if signals.stopped() || parent <= 1 || native::parent() != parent {
        return Err(failure::Cause::new(
            "setup stopped",
            std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "original parent or stop retired setup",
            ),
        ));
    }
    native::create(&options, cleanup)
}

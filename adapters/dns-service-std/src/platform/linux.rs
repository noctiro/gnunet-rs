//! Linux interception controls and exclusive TUN provisioning.
use super::{Options, pump, routing::Routing, validate};
use gnunet_tun_host::{Action, AsyncTun, OwnedTun, Timing};
use nix::unistd::{Uid, getegid, geteuid, getuid, seteuid};
use std::{future::poll_fn, io, task::Poll, time::Duration};
mod control;
/// Real helper execution; caller supplies current-thread Tokio runtime. Normal
/// zero exit is available only after original controls and source close succeed.
/// No signal/process/key/network setup is executed by merely compiling this API.
pub async fn run(options: Options) -> io::Result<()> {
    validate(&options)?;
    if !geteuid().is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "DNS helper requires actual effective root",
        ));
    }
    // Validate the actual post-exec parent/group before enabling interception.
    // The mark exemption must cover the daemon's real DNSSTUB sockets.
    let parent = u32::try_from(nix::unistd::getppid().as_raw())
        .map_err(|_| io::Error::other("DNS helper original parent PID"))?;
    crate::helper_group::check(parent)?;
    let real_uid = getuid();
    let gid = getegid().as_raw();
    let routing = (!options.skip_routing).then(Routing::system).transpose()?;
    let mut pump = pump::Pump::new()?;
    let Some(mut tun) = prepare_tun(&options, &mut pump).await? else {
        return Ok(());
    };
    // Publish policy only after the packet source is configured and registered.
    let mut controls = None;
    let startup = async {
        if let Some(routing) = routing {
            controls =
                control::Controls::acquire(tun.info().index, gid, routing, &mut pump).await?;
            let Some(controls) = &mut controls else {
                return Ok(false);
            };
            controls
                .install(async || continue_startup(&mut pump).await)
                .await
        } else {
            continue_startup(&mut pump).await
        }
    }
    .await;
    let first = match startup {
        Ok(false) => None,
        Err(error) => Some(error),
        Ok(true) => match seteuid(real_uid) {
            Ok(()) => {
                let report = pump.run(&mut tun).await;
                let _diagnostic = std::io::Write::write_fmt(
                    &mut std::io::stderr().lock(),
                    format_args!(
                        "DNS helper original pump captured={} tun-written={} pipe-bytes={} discarded={} pending-prefix={:?} input-prefix={:?} native-loss={:?}\n",
                        report.captured,
                        report.tun_written,
                        report.pipe_written,
                        report.discarded,
                        report.pending_prefix,
                        report.input_prefix,
                        report.native_loss
                    ),
                );
                report.first
            }
            Err(error) => Some(error.into()),
        },
    };
    // Physical source stays owned while original policy rules are removed. Every
    // independent cleanup is attempted even after the first one fails.
    let privilege = seteuid(Uid::from_raw(0)).err().map(io::Error::from);
    let cleanup = if let Some(control) = controls.as_mut() {
        control.cleanup().await
    } else {
        control::Cleanup::default()
    };
    let close = tun.close().close_error;
    if first.is_none() && privilege.is_none() && cleanup.is_empty() && close.is_none() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "DNS helper failure original={first:?} regain-root={privilege:?} control-cleanup={cleanup:?} TUN-close={close:?}"
        )))
    }
}

async fn prepare_tun(options: &Options, pump: &mut pump::Pump) -> io::Result<Option<AsyncTun>> {
    if !continue_startup(pump).await? {
        return Ok(None);
    }
    let mut tun = OwnedTun::open_linux_exclusive(
        Some(&options.interface),
        true,
        gnunet_tun_host::Limits {
            packet_bytes: 65527,
        },
    )?;
    match configure(&mut tun, options, pump).await {
        Ok(true) => AsyncTun::new(tun).map(Some),
        stopped => match (stopped, tun.close()) {
            (Ok(_), Ok(())) => Ok(None),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(close)) => Err(io::Error::other(format!(
                "{error}; independent TUN close: {close}"
            ))),
        },
    }
}

async fn configure(
    tun: &mut OwnedTun,
    options: &Options,
    pump: &mut pump::Pump,
) -> io::Result<bool> {
    for action in [
        Action::Mtu(65527),
        Action::Ipv4Address(options.ipv4),
        Action::Ipv4Netmask(options.mask),
        Action::Ipv6Address {
            address: options.ipv6,
            prefix: options.prefix,
        },
        Action::LinkUp(true),
    ] {
        if !continue_startup(pump).await? {
            return Ok(false);
        }
        let effect = tun.plan(action, tokio::time::Instant::now() + Duration::from_secs(5))?;
        let applied = tun.apply(effect).map_err(|failure| failure.error)?;
        if applied.timing() != Timing::Timely {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS original TUN configuration completed late",
            ));
        }
    }
    if !options.skip_routing {
        if !continue_startup(pump).await? {
            return Ok(false);
        }
        tun.allow_linux_asymmetric_ipv4()?;
    }
    continue_startup(pump).await
}

async fn continue_startup(pump: &mut pump::Pump) -> io::Result<bool> {
    poll_fn(|cx| {
        Poll::Ready(match pump.poll_stop(cx) {
            Poll::Pending => Ok(true),
            Poll::Ready(stop) => stop.map(|()| false),
        })
    })
    .await
}

//! Actual ARM configuration with separate explicit host quotas.
use super::{Failure, shutdown::Grace};
use crate::{reactor, registry};
use gnunet_arm_core::wire::ArmAbi;
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_service_runtime::{
    LocalListenerAccess,
    credentials::UnixAccess,
    framing::{HEADER_LEN, MAX_MESSAGE_SIZE},
    service::ShutdownMode,
    service_options,
};
use std::{path::PathBuf, time::Duration};
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(b"arm-rust", key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn duration(c: &Configuration, key: &[u8], default: Duration) -> Result<Duration, Failure> {
    let d = c
        .get_optional_time(b"arm-rust", key)?
        .map(Duration::from_micros)
        .unwrap_or(default);
    if d.is_zero()
        || d.as_micros() >= u64::MAX as u128
        || tokio::time::Instant::now().checked_add(d).is_none()
    {
        return Err("ARM duration must be finite and nonzero".into());
    }
    Ok(d)
}
pub(super) struct Settings {
    pub(super) native: reactor::Limits,
    pub(super) registry: registry::Limits,
    pub(super) control_access: reactor::ControlAccess,
    pub(super) listeners: usize,
    pub(super) addresses: usize,
    pub(super) frames: usize,
    #[cfg(unix)]
    pub(super) helper: PathBuf,
    pub(super) abi: ArmAbi,
    pub(super) shutdown: Grace,
    pub(super) resource: Option<PathBuf>,
}
impl Settings {
    pub(super) fn local_listener_access(&self) -> LocalListenerAccess {
        self.control_access.local_listener_access()
    }

    #[cfg(windows)]
    pub(super) fn unix_access(&self) -> UnixAccess {
        self.control_access.unix_access()
    }

    pub(super) fn read(c: &Configuration) -> Result<Self, Failure> {
        let d = reactor::Limits::default();
        let services = number(c, b"MAX_SERVICES", d.services)?;
        let clients = number(c, b"MAX_CLIENTS", d.clients)?;
        let process = platform::process(c, services)?;
        let native = reactor::Limits {
            clients,
            services,
            frame_bytes: number(c, b"FRAME_BYTES", d.frame_bytes)?,
            tx_bytes: number(c, b"TX_BYTES", d.tx_bytes)?,
            tx_frames: number(c, b"TX_FRAMES", d.tx_frames)?,
            io_slice: number(c, b"IO_SLICE_BYTES", d.io_slice)?,
            settlement_budget: number(c, b"SETTLEMENT_BUDGET", d.settlement_budget)?,
            diagnostics: number(c, b"DIAGNOSTICS", d.diagnostics)?,
            process,
        };
        let listeners = number(c, b"MAX_LISTENERS", 1024)?;
        let addresses = number(c, b"ADDRESSES_PER_SERVICE", 64)?;
        let frames = number(c, b"FRAME_SLOTS", 64)?;
        if services == 0
            || services > 4096
            || clients == 0
            || clients > 4096
            || !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&native.frame_bytes)
            || native.tx_bytes < MAX_MESSAGE_SIZE
            || native.tx_frames == 0
            || native.tx_frames > 65536
            || native.io_slice == 0
            || native.settlement_budget == 0
            || native.diagnostics > 65536
            || listeners == 0
            || listeners > 65535
            || addresses == 0
            || addresses > 1024
            || frames == 0
            || frames > 65536
        {
            return Err("invalid finite ARM resource profile".into());
        }
        let abi = ArmAbi::configured(c.get(b"arm-rust", b"ABI"))?;
        #[cfg(unix)]
        let helper = platform::helper(c)?;
        let shutdown = Grace::new(
            duration(c, b"SHUTDOWN_GRACE", Duration::from_secs(5))?,
            duration(c, b"KILL_GRACE", Duration::from_secs(5))?,
        )?;
        Ok(Self {
            native,
            registry: registry::Limits {
                services,
                command_bytes: platform::command_bytes(process),
                substitutions: number(c, b"MAX_SUBSTITUTIONS", 65535)?,
            },
            control_access: reactor::ControlAccess::new(
                service_options(c, b"arm", ShutdownMode::Immediate)?.access,
                UnixAccess::from_config(c, b"arm")?,
            ),
            listeners,
            addresses,
            frames,
            #[cfg(unix)]
            helper,
            abi,
            shutdown,
            resource: c
                .get(b"arm", b"RESOURCE_DIAGNOSTICS")
                .map(|_| c.get_filename(b"arm", b"RESOURCE_DIAGNOSTICS", &ProcessEnvironment))
                .transpose()?,
        })
    }
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;

#[cfg(test)]
mod tests {
    use super::{Configuration, Failure, LocalListenerAccess, Settings};

    #[test]
    fn control_listener_uses_the_checked_local_policy() -> Result<(), Failure> {
        use LocalListenerAccess::{Everyone, Group, Owner};
        for (uid, gid, endpoint) in [
            (None, None, Owner),
            (Some(b"NO".as_slice()), Some(b"NO".as_slice()), Everyone),
            (None, Some(b"YES".as_slice()), Group),
            (Some(b"YES".as_slice()), Some(b"YES".as_slice()), Owner),
        ] {
            let mut config = Configuration::default();
            #[cfg(unix)]
            config.set_value(
                b"arm-rust",
                b"SPAWN_HELPER",
                Some(b"/gnunet-arm-spawn-helper"),
            )?;
            config.set_value(b"arm", b"UNIX_MATCH_UID", uid)?;
            config.set_value(b"arm", b"UNIX_MATCH_GID", gid)?;
            let settings = Settings::read(&config)?;
            let access = settings.control_access.unix_access();
            if settings.local_listener_access() != endpoint
                || access.match_uid != (uid == Some(b"YES"))
                || access.match_gid != (gid == Some(b"YES"))
            {
                return Err(format!(
                    "ARM local policy ({uid:?}, {gid:?}) did not select {endpoint:?}"
                )
                .into());
            }
            config.set_value(b"arm", b"UNIX_MATCH_GID", Some(b"invalid"))?;
            if Settings::read(&config).is_ok() {
                return Err("ARM accepted a malformed local access option".into());
            }
        }
        Ok(())
    }
}

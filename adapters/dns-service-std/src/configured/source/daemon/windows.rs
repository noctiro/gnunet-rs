//! Explicit Windows WFP, WinDivert capture or Wintun device selection.
use crate::configured::{
    Failure,
    settings::{LOCAL, duration, yes},
};
use crate::{PacketSource, WfpLimits};
use gnunet_config::{Configuration, ProcessEnvironment};
use std::{net::IpAddr, path::PathBuf};

#[cfg(feature = "tun-device")]
mod wintun;

pub(crate) struct Settings(Backend);
enum Backend {
    WinDivert {
        dll: PathBuf,
    },
    Wfp(WfpLimits),
    #[cfg(feature = "tun-device")]
    Tun(wintun::Settings),
}
impl Settings {
    pub fn label(&self) -> &'static str {
        match &self.0 {
            Backend::WinDivert { .. } => "windivert",
            Backend::Wfp(_) => "wfp",
            #[cfg(feature = "tun-device")]
            Backend::Tun(_) => "wintun",
        }
    }
    pub(super) fn read(config: &Configuration, exit: IpAddr) -> Result<Self, Failure> {
        if config.get(LOCAL, b"HELPER_BINARY").is_some() {
            return Err("HELPER_BINARY is only supported on Unix".into());
        }
        let skip_routing = yes(config, b"SKIP_ROUTING_SETUP", false)?;
        let default: &[u8] = if skip_routing {
            b"WINTUN"
        } else {
            b"WINDIVERT"
        };
        let backend = config.get(LOCAL, b"WINDOWS_BACKEND").unwrap_or(default);
        if backend.eq_ignore_ascii_case(b"WFP") {
            if skip_routing {
                return Err("WINDOWS_BACKEND=WFP requires SKIP_ROUTING_SETUP=NO".into());
            }
            if config.get(LOCAL, b"WINDIVERT_DLL").is_some()
                || config.get(LOCAL, b"WINTUN_DLL").is_some()
            {
                return Err(
                    "WINDOWS_BACKEND=WFP does not accept WINDIVERT_DLL or WINTUN_DLL".into(),
                );
            }
            let defaults = WfpLimits::default();
            return Ok(Self(Backend::Wfp(WfpLimits {
                open_timeout: duration(config, b"NATIVE_OPEN_TIMEOUT", defaults.open_timeout)?,
                ..defaults
            })));
        }
        if backend.eq_ignore_ascii_case(b"WINDIVERT") {
            if skip_routing {
                return Err("WINDOWS_BACKEND=WINDIVERT requires SKIP_ROUTING_SETUP=NO".into());
            }
            if config.get(LOCAL, b"WINDIVERT_DLL").is_none() {
                return Err("Automatic Windows DNS interception requires an explicit trusted official WINDIVERT_DLL and an already installed WinDivert 2.2 driver".into());
            }
            if config.get(LOCAL, b"WINTUN_DLL").is_some() {
                return Err("Automatic interception uses WINDIVERT_DLL; WINTUN_DLL requires SKIP_ROUTING_SETUP=YES".into());
            }
            let dll = config.get_absolute_filename(LOCAL, b"WINDIVERT_DLL", &ProcessEnvironment)?;
            return Ok(Self(Backend::WinDivert { dll }));
        }
        if !backend.eq_ignore_ascii_case(b"WINTUN") {
            return Err("WINDOWS_BACKEND must be WFP, WINDIVERT or WINTUN".into());
        }
        #[cfg(feature = "tun-device")]
        {
            wintun::Settings::read(config, exit, skip_routing)
                .map(Backend::Tun)
                .map(Self)
        }

        #[cfg(not(feature = "tun-device"))]
        {
            let _ = exit;
            Err("WINDOWS_BACKEND=WINTUN requires the tun-device feature".into())
        }
    }
}

fn upstream_sockets(
    upstream: &mut crate::Upstream,
    exit: IpAddr,
) -> Result<gnunet_dnsstub_host::SocketReservations, Failure> {
    let family = match exit {
        IpAddr::V4(_) => gnunet_dnsstub_host::Family::V4,
        IpAddr::V6(_) => gnunet_dnsstub_host::Family::V6,
    };
    Ok(upstream
        .standard_owner_mut()
        .ok_or("Windows capture requires actual standard UDP socket reservations")?
        .reserve_sockets(family)?)
}

#[expect(
    unsafe_code,
    reason = "WINDIVERT_DLL explicitly selects the trusted provider and its corresponding ABI"
)]
pub(super) async fn open<'id>(
    settings: Settings,
    upstream: &mut crate::Upstream,
    exit: IpAddr,
) -> Result<PacketSource<'id>, Failure> {
    match settings.0 {
        Backend::WinDivert { dll } => {
            let reservations = upstream_sockets(upstream, exit)?;
            // SAFETY: WINDIVERT_DLL explicitly selects the trusted official
            // thread-safe C ABI, including dependencies and callback destruction.
            let driver = unsafe { gnunet_native::windivert::Driver::load(&dll) }?;
            Ok(PacketSource::capture(
                &driver,
                reservations,
                gnunet_native::windivert::Limits::default(),
            )?)
        }
        Backend::Wfp(limits) => {
            let reservations = upstream_sockets(upstream, exit)?;
            Ok(PacketSource::wfp(reservations, limits).await?)
        }
        #[cfg(feature = "tun-device")]
        Backend::Tun(settings) => wintun::open(settings),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configured::settings::Settings as ServiceSettings;

    #[test]
    fn only_the_selected_windows_backend_checks_interface_settings() -> Result<(), Failure> {
        let mut config = Configuration::default();
        config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;
        config.set_value(b"dns", b"IPV4ADDR", Some(b"192.0.2.53"))?;
        config.set_value(b"dns", b"IPV6PREFIX", Some(b"129"))?;
        let oversized_name = "x".repeat(129);
        config.set_value(b"dns", b"IFNAME", Some(oversized_name.as_bytes()))?;
        config.set_value(LOCAL, b"WINDOWS_BACKEND", Some(b"WFP"))?;
        if ServiceSettings::read(&config)?.packets.label() != "wfp" {
            return Err("WFP selection depends on unused interface settings".into());
        }
        config.set_value(LOCAL, b"WINDOWS_BACKEND", None)?;
        config.set_value(LOCAL, b"WINDIVERT_DLL", Some(br"C:\GNUnet\WinDivert.dll"))?;
        if ServiceSettings::read(&config)?.packets.label() != "windivert" {
            return Err("WinDivert selection depends on unused interface settings".into());
        }

        config.set_value(LOCAL, b"WINDIVERT_DLL", None)?;
        config.set_value(LOCAL, b"WINTUN_DLL", Some(br"C:\GNUnet\wintun.dll"))?;
        config.set_value(b"dns", b"SKIP_ROUTING_SETUP", Some(b"YES"))?;
        #[cfg(not(feature = "tun-device"))]
        if !matches!(ServiceSettings::read(&config), Err(error) if error.to_string().contains("requires the tun-device feature"))
        {
            return Err("a configuration without TUN accepted a Wintun adapter".into());
        }
        #[cfg(feature = "tun-device")]
        {
            config.set_value(LOCAL, b"WINTUN_MODE", Some(b"existing"))?;
            if !matches!(ServiceSettings::read(&config), Err(error) if error.to_string().contains("invalid Windows DNS IFNAME"))
            {
                return Err("existing Wintun adapter lookup did not validate IFNAME".into());
            }
            config.set_value(b"dns", b"IFNAME", Some(b"GNUnet DNS"))?;
            if ServiceSettings::read(&config)?.packets.label() != "wintun" {
                return Err("existing Wintun adapter selection depends on unused addresses".into());
            }

            config.set_value(LOCAL, b"WINTUN_MODE", None)?;
            if !matches!(ServiceSettings::read(&config), Err(error) if error.to_string().contains("IPV6PREFIX exceeds"))
            {
                return Err("Wintun create did not validate its IPv6 prefix".into());
            }
            config.set_value(b"dns", b"IPV6PREFIX", None)?;
            if !matches!(ServiceSettings::read(&config), Err(error) if error.to_string().contains("DNS_EXIT must differ"))
            {
                return Err("Wintun create accepted a colliding resolver address".into());
            }
            config.set_value(b"dns", b"IPV4ADDR", None)?;
            if ServiceSettings::read(&config)?.packets.label() != "wintun" {
                return Err("valid Wintun create configuration did not select its adapter".into());
            }
        }
        Ok(())
    }
}

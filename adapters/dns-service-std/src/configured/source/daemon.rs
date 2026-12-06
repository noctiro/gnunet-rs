//! Concrete helper/device settings, independent of shared DNS phase policy.
#[cfg(unix)]
use crate::{
    Helper, HelperOptions,
    configured::settings::{LOCAL, duration, text, yes},
};
use crate::{PacketSource, Upstream, configured::Failure};
use gnunet_config::Configuration;
use std::{net::IpAddr, time::Duration};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(unix, all(windows, feature = "tun-device")))]
mod tun;
#[cfg(windows)]
mod windows;

pub(in crate::configured) enum Settings {
    #[cfg(unix)]
    Helper(HelperOptions),
    #[cfg(windows)]
    Windows(windows::Settings),
    #[cfg(target_os = "linux")]
    Transparent(linux::Settings),
}
impl Settings {
    pub(super) fn label(&self) -> &'static str {
        match self {
            #[cfg(unix)]
            Self::Helper(_) => "helper",
            #[cfg(windows)]
            Self::Windows(settings) => settings.label(),
            #[cfg(target_os = "linux")]
            Self::Transparent(_) => "tproxy",
        }
    }

    pub(super) async fn open<'id>(
        self,
        upstream: &mut Upstream,
        exit: IpAddr,
    ) -> Result<PacketSource<'id>, Failure> {
        let _ = (&upstream, exit);
        match self {
            #[cfg(unix)]
            Self::Helper(options) => Ok(PacketSource::helper(Helper::spawn(options)?)),
            #[cfg(windows)]
            Self::Windows(options) => windows::open(options, upstream, exit).await,
            #[cfg(target_os = "linux")]
            Self::Transparent(options) => linux::open(options, upstream, exit).await,
        }
    }
}

#[cfg(unix)]
fn helper_binary(c: &Configuration) -> Result<std::path::PathBuf, Failure> {
    let binary = if c.get(LOCAL, b"HELPER_BINARY").is_some() {
        c.get_absolute_filename(LOCAL, b"HELPER_BINARY", &gnunet_config::ProcessEnvironment)?
    } else {
        c.suid_binary_path_with(b"gnunet-helper-dns", &mut Default::default())?
    };
    if !binary.is_absolute() {
        return Err("DNS helper path must be absolute".into());
    }
    Ok(binary)
}

#[cfg(unix)]
pub(super) fn read(
    c: &Configuration,
    slice: usize,
    grace: Duration,
    exit: IpAddr,
) -> Result<Settings, Failure> {
    #[cfg(target_os = "linux")]
    if let Some(settings) = linux::read(c)? {
        return Ok(Settings::Transparent(settings));
    }
    let interface = text(
        c,
        b"IFNAME",
        if cfg!(target_os = "macos") {
            "utun"
        } else {
            "gnunet-dns"
        },
    )?;
    if interface.is_empty()
        || interface.len() >= 16
        || !interface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    {
        return Err("invalid DNS IFNAME".into());
    }
    let addresses = tun::Addresses::read(c, exit)?;
    let (ipv4, mask) = addresses.ipv4();
    let (ipv6, prefix) = addresses.ipv6();
    Ok(Settings::Helper(HelperOptions {
        program: helper_binary(c)?,
        interface: interface.to_owned(),
        ipv6,
        prefix,
        ipv4,
        mask,
        skip_routing: yes(c, b"SKIP_ROUTING_SETUP", false)?,
        frame_bytes: 65535,
        io_slice_bytes: slice,
        input_lifetime: duration(c, b"HELPER_INPUT_LIFETIME", Duration::from_secs(10))?,
        stop_grace: grace,
    }))
}

#[cfg(windows)]
pub(super) fn read(
    c: &Configuration,
    _slice: usize,
    _grace: Duration,
    exit: IpAddr,
) -> Result<Settings, Failure> {
    windows::Settings::read(c, exit).map(Settings::Windows)
}

#[cfg(all(test, unix))]
#[test]
fn helper_resolution_uses_the_selected_installation_policy() -> Result<(), Failure> {
    use std::path::Path;
    let mut config = Configuration::default();
    config.set_value(b"PATHS", b"SUID_BINARY_PATH", Some(b"/selected/libexec"))?;
    if helper_binary(&config)? != Path::new("/selected/libexec/gnunet-helper-dns") {
        return Err("DNS helper ignored the installation policy".into());
    }
    config.set_value(LOCAL, b"HELPER_BINARY", Some(b"/selected/helper"))?;
    if helper_binary(&config)? != Path::new("/selected/helper") {
        return Err("DNS helper ignored its explicit override".into());
    }
    config.set_value(LOCAL, b"HELPER_BINARY", Some(b"$SUID_BINARY_PATH/explicit"))?;
    if helper_binary(&config)? != Path::new("/selected/libexec/explicit") {
        return Err("DNS helper ignored the absolute configured expansion".into());
    }
    config.set_value(LOCAL, b"HELPER_BINARY", Some(b"relative-helper"))?;
    if helper_binary(&config).is_ok() {
        return Err("DNS helper accepted a relative executable".into());
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[test]
fn unix_helper_checks_its_address_plan_at_startup() -> Result<(), Failure> {
    let mut config = Configuration::default();
    config.set_value(LOCAL, b"HELPER_BINARY", Some(b"/selected/helper"))?;
    let upstream = "192.0.2.53".parse()?;
    let load = |c: &Configuration| read(c, 4096, Duration::from_secs(1), upstream);

    config.set_value(b"dns", b"IPV4MASK", Some(b"255.0.255.0"))?;
    if !matches!(load(&config), Err(error) if error.to_string().contains("mask must be contiguous"))
    {
        return Err("the helper accepted a noncontiguous IPv4 mask".into());
    }
    config.set_value(b"dns", b"IPV4MASK", None)?;
    config.set_value(b"dns", b"IPV4ADDR", Some(b"192.0.2.53"))?;
    if !matches!(load(&config), Err(error) if error.to_string().contains("DNS_EXIT must differ")) {
        return Err("the helper accepted its own interface address as DNS_EXIT".into());
    }
    config.set_value(b"dns", b"IPV4ADDR", None)?;
    load(&config)?;
    Ok(())
}

#[cfg(all(
    test,
    any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        windows
    )
))]
#[test]
fn packaged_dns_profile_preserves_native_defaults() -> Result<(), Failure> {
    let profile = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/xtask/node/profiles/dns.conf");
    let mut config = Configuration::default();
    config.parse(profile)?;
    if config.get(b"dns", b"DNS_EXIT").is_some() {
        return Err("the packaged DNS profile must require an upstream".into());
    }
    config.set_value(b"dns", b"DNS_EXIT", Some(b"192.0.2.53"))?;

    #[cfg(unix)]
    {
        config.set_value(LOCAL, b"HELPER_BINARY", Some(b"/selected/helper"))?;
        match crate::configured::settings::Settings::read(&config)?.packets {
            super::Settings::Daemon(Settings::Helper(helper)) if !helper.skip_routing => (),
            _ => return Err("the packaged DNS profile changed the default helper routing".into()),
        }
    }

    #[cfg(windows)]
    {
        let section = crate::configured::settings::LOCAL;
        config.set_value(section, b"WINDIVERT_DLL", Some(br"C:\GNUnet\WinDivert.dll"))?;
        if crate::configured::settings::Settings::read(&config)?
            .packets
            .label()
            != "windivert"
        {
            return Err("the packaged DNS profile changed the Windows backend default".into());
        }
        config.set_value(section, b"WINDIVERT_DLL", None)?;
        config.set_value(section, b"WINDOWS_BACKEND", Some(b"WFP"))?;
        if crate::configured::settings::Settings::read(&config)?
            .packets
            .label()
            != "wfp"
        {
            return Err("the packaged DNS profile prevented explicit WFP selection".into());
        }
    }
    Ok(())
}

//! Original Wintun selection, interface setup and native device adoption.
use super::super::tun::Addresses;
use crate::{
    PacketSource,
    configured::{
        Failure,
        settings::{LOCAL, text},
    },
};
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_tun_host::{
    Action, AsyncTun, OwnedTun, Timing, Version,
    wintun::{Driver, RingCapacity},
};
use std::{error::Error, ffi::OsStr, fmt, io, net::IpAddr, path::PathBuf, time::Duration};

enum Mode {
    Create(Addresses),
    Existing,
}
pub(super) struct Settings {
    dll: PathBuf,
    capacity: RingCapacity,
    mode: Mode,
    interface: String,
}
impl Settings {
    pub(super) fn read(
        config: &Configuration,
        exit: IpAddr,
        skip_routing: bool,
    ) -> Result<Self, Failure> {
        if !skip_routing {
            return Err("WINDOWS_BACKEND=WINTUN requires SKIP_ROUTING_SETUP=YES".into());
        }
        if config.get(LOCAL, b"WINDIVERT_DLL").is_some() {
            return Err("WINDIVERT_DLL requires SKIP_ROUTING_SETUP=NO".into());
        }
        if config.get(LOCAL, b"WINTUN_DLL").is_none() {
            return Err("Windows DNS requires an explicit trusted official WINTUN_DLL".into());
        }
        let dll = config.get_absolute_filename(LOCAL, b"WINTUN_DLL", &ProcessEnvironment)?;
        let capacity = config
            .get_optional_size(LOCAL, b"WINTUN_RING_BYTES")?
            .map(u32::try_from)
            .transpose()?
            .map(RingCapacity::new)
            .transpose()?
            .unwrap_or(RingCapacity::MIN);
        let mode = match config.get(LOCAL, b"WINTUN_MODE").unwrap_or(b"create") {
            b"create" => Mode::Create(Addresses::read(config, exit)?),
            b"existing" => Mode::Existing,
            _ => return Err("WINTUN_MODE must be create or existing".into()),
        };
        let interface = text(config, b"IFNAME", "gnunet-dns")?;
        if interface.is_empty()
            || interface.encode_utf16().count() > 128
            || interface.contains('\0')
        {
            return Err("invalid Windows DNS IFNAME".into());
        }
        Ok(Self {
            dll,
            capacity,
            mode,
            interface: interface.to_owned(),
        })
    }
}
#[derive(Debug)]
struct SetupFailure {
    original: io::Error,
    close: Option<io::Error>,
}
impl fmt::Display for SetupFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DNS Wintun setup: {}; independent close: {:?}",
            self.original, self.close
        )
    }
}
impl Error for SetupFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.original)
    }
}
fn configure(tun: &mut OwnedTun, addresses: &Addresses) -> io::Result<()> {
    let until = tokio::time::Instant::now()
        .checked_add(Duration::from_secs(5))
        .ok_or_else(|| io::Error::other("DNS Wintun setup deadline overflow"))?;
    let (ipv4, mask) = addresses.ipv4();
    let (ipv6, prefix) = addresses.ipv6();
    for action in [
        Action::Ipv4Address(ipv4),
        Action::Ipv4Netmask(mask),
        Action::Ipv6Address {
            address: ipv6,
            prefix,
        },
        Action::IpMtu {
            version: Version::V4,
            bytes: 1280,
        },
        Action::IpMtu {
            version: Version::V6,
            bytes: 1280,
        },
        Action::LinkUp(true),
    ] {
        let effect = tun.plan(action, until)?;
        let receipt = tun.apply(effect).map_err(|error| error.error)?;
        if receipt.timing() != Timing::Timely {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS Wintun configuration completed late",
            ));
        }
    }
    Ok(())
}

#[expect(
    unsafe_code,
    reason = "WINTUN_DLL explicitly selects the trusted provider and its corresponding ABI"
)]
pub(super) fn open<'id>(settings: Settings) -> Result<PacketSource<'id>, Failure> {
    // SAFETY: WINTUN_DLL is an explicit operator trust decision; no provider
    // search, implicit DLL filename, download or alternate ABI is selected.
    let driver = unsafe { Driver::load(&settings.dll) }?;
    let name = OsStr::new(&settings.interface);
    let adapter = match &settings.mode {
        Mode::Create(_) => driver.create(name, OsStr::new("GNUnet DNS"), None)?,
        Mode::Existing => driver.open(name)?,
    };
    let session = adapter.start(settings.capacity)?;
    let mut tun = OwnedTun::from_wintun(
        session,
        gnunet_tun_host::Limits {
            packet_bytes: 65527,
        },
    )?;
    // Existing adapters are borrowed unchanged. Only a newly created adapter
    // may receive addresses, family MTUs and administrative-state changes.
    if let Mode::Create(addresses) = &settings.mode
        && let Err(original) = configure(&mut tun, addresses)
    {
        return Err(Box::new(SetupFailure {
            original,
            close: tun.close().err(),
        }));
    }
    Ok(PacketSource::device(AsyncTun::new(tun)?))
}

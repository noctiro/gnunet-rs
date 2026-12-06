//! Actual owned native interface snapshots with finite metadata/address limits.
//! No libgnunet, shell command, DNS, route mutation or background monitor.
use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};
mod source;
pub use source::select_link_local_zone;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
pub use unix::snapshot;
#[cfg(windows)]
pub use windows::snapshot;
#[cfg(windows)]
mod identity;
#[cfg(any(windows, test))]
mod identity_value;
#[cfg(all(test, unix))]
pub(crate) use identity_value::Identity;
#[cfg(windows)]
mod rename;
#[cfg(windows)]
mod table;
#[cfg(windows)]
pub use identity::Identity;
#[cfg(windows)]
mod retirement;
#[cfg(windows)]
pub(crate) use identity::compartment;
#[cfg(windows)]
pub(crate) use retirement::require_vacant;
#[cfg(windows)]
pub use retirement::{InterfacePresence, RetiredScope, RetirementLimits};
#[cfg(all(test, unix))]
#[path = "interfaces/retirement/selection.rs"]
mod retirement_selection_model;
/// Actual native interface state, keeping platform flag words distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceState {
    /// Original POSIX IFF_* flags.
    #[cfg(unix)]
    UnixFlags(u32),
    /// Original Windows adapter facts; flag bits are not interpreted as POSIX.
    #[cfg(windows)]
    Windows {
        /// Original adapter flags.
        flags: u32,
        /// Native IF_OPER_STATUS value.
        oper_status: i32,
        /// Native NET_IF_ACCESS_TYPE from GetIfEntry2.
        access_type: i32,
        /// Native IANA interface type.
        if_type: u32,
        /// Native per-address duplicate-address-detection state.
        dad_state: i32,
    },
}
/// Explicit snapshot limits; exceeding a limit fails the whole snapshot instead
/// of silently turning an incomplete scan into address removals.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum native linked-list nodes examined, including non-IP entries.
    pub nodes: usize,
    /// Maximum retained IP address rows.
    pub addresses: usize,
    /// Maximum bytes in one native interface name.
    pub name_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            nodes: 4096,
            addresses: 1024,
            name_bytes: 256,
        }
    }
}
/// Actual kernel-provided interface address. Scope/flow/netmask are retained.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InterfaceAddress {
    /// Bounded original native interface name, without NUL.
    pub name: Vec<u8>,
    /// Actual native interface index, or0 if unavailable.
    pub index: u32,
    /// Original native interface state.
    pub state: InterfaceState,
    /// Actual interface Internet address.
    pub address: SocketAddr,
    /// Actual netmask when supplied by getifaddrs.
    pub netmask: Option<IpAddr>,
}
impl InterfaceAddress {
    /// Native up-state observation. No remote connectivity is inferred.
    pub fn is_up(&self) -> bool {
        match self.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(flags) => flags & (libc::IFF_UP as u32) != 0,
            #[cfg(windows)]
            InterfaceState::Windows { oper_status, .. } => {
                oper_status == windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp
            }
        }
    }
    /// Whether captured state permits this address as a unicast source.
    /// Windows additionally requires preferred/deprecated DAD state. POSIX
    /// getifaddrs supplies interface flags but no portable per-address DAD state.
    pub fn is_usable(&self) -> bool {
        if !self.is_up() {
            return false;
        }
        match self.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(_) => true,
            #[cfg(windows)]
            InterfaceState::Windows { dad_state, .. } => matches!(
                dad_state,
                windows_sys::Win32::Networking::WinSock::IpDadStatePreferred
                    | windows_sys::Win32::Networking::WinSock::IpDadStateDeprecated
            ),
        }
    }
    /// Whether this native interface supports IPv4 broadcast addressing.
    pub fn supports_ipv4_broadcast(&self) -> bool {
        match self.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(flags) => flags & (libc::IFF_BROADCAST as u32) != 0,
            #[cfg(windows)]
            InterfaceState::Windows { access_type, .. } => {
                access_type == windows_sys::Win32::NetworkManagement::Ndis::NET_IF_ACCESS_BROADCAST
            }
        }
    }
    /// Actual native loopback-interface classification.
    pub fn is_loopback(&self) -> bool {
        match self.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(flags) => flags & (libc::IFF_LOOPBACK as u32) != 0,
            #[cfg(windows)]
            InterfaceState::Windows { if_type, .. } => {
                if_type
                    == windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_SOFTWARE_LOOPBACK
            }
        }
    }
}
/// Scope observed from the destination and a current interface snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// The destination is loopback regardless of interface state.
    Loopback,
    /// The destination matches a usable interface address's non-loopback prefix.
    Local,
    /// A non-link-local destination matches no usable prefix in the snapshot.
    External,
}

/// Classify an Internet destination. Without a current snapshot only loopback
/// is known. Use prefixes from usable rows, excluding literal loopback IPs
/// as the official TRANSPORT classifier does. This keeps non-loopback aliases
/// on an up loopback interface eligible for classification. A link-local IPv6
/// destination requires a matching interface zone. Pass an empty slice only
/// for a complete scan with no rows.
pub fn classify(rows: Option<&[InterfaceAddress]>, remote: SocketAddr) -> Option<Scope> {
    // A dual-stack socket may report IPv4 in mapped form. Use its logical
    // family for prefix matching; the caller keeps the native socket address.
    let ip = remote.ip().to_canonical();
    if ip.is_loopback() {
        return Some(Scope::Loopback);
    }
    let zone = match remote {
        SocketAddr::V6(address) if address.ip().is_unicast_link_local() => {
            Some(NonZeroU32::new(address.scope_id())?)
        }
        _ => None,
    };
    let local = rows?.iter().any(|row| {
        if !row.is_usable() || row.address.ip().to_canonical().is_loopback() {
            return false;
        }
        match (ip, row.address, row.netmask) {
            (IpAddr::V4(remote), SocketAddr::V4(local), Some(IpAddr::V4(mask))) => {
                (remote.to_bits() ^ local.ip().to_bits()) & mask.to_bits() == 0
            }
            (IpAddr::V6(remote), SocketAddr::V6(local), Some(IpAddr::V6(mask))) => {
                if zone.is_some() && row.link_local_zone() != zone {
                    return false;
                }
                (remote.to_bits() ^ local.ip().to_bits()) & mask.to_bits() == 0
            }
            _ => false,
        }
    });
    if local {
        Some(Scope::Local)
    } else {
        // Link-local traffic cannot become external merely because the
        // snapshot no longer contains a matching interface.
        zone.is_none().then_some(Scope::External)
    }
}

#[cfg(test)]
mod tests {
    use super::{InterfaceAddress, InterfaceState, Scope, classify, select_link_local_zone};
    use gnunet_types::Error;
    use std::net::{AddrParseError, IpAddr, SocketAddr};

    fn row(address: SocketAddr, index: u32, mask: IpAddr) -> InterfaceAddress {
        #[cfg(unix)]
        let state = InterfaceState::UnixFlags(libc::IFF_UP as u32);
        #[cfg(windows)]
        let state = InterfaceState::Windows {
            flags: 0,
            oper_status: windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp,
            access_type: 0,
            if_type: 0,
            dad_state: windows_sys::Win32::Networking::WinSock::IpDadStatePreferred,
        };
        InterfaceAddress {
            name: Vec::new(),
            index,
            state,
            address,
            netmask: Some(mask),
        }
    }

    fn mark_down(row: &mut InterfaceAddress) {
        match &mut row.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(flags) => *flags &= !(libc::IFF_UP as u32),
            #[cfg(windows)]
            InterfaceState::Windows { oper_status, .. } => {
                *oper_status = windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusDown;
            }
        }
    }

    fn mark_loopback_interface(row: &mut InterfaceAddress) {
        match &mut row.state {
            #[cfg(unix)]
            InterfaceState::UnixFlags(flags) => *flags |= libc::IFF_LOOPBACK as u32,
            #[cfg(windows)]
            InterfaceState::Windows { if_type, .. } => {
                *if_type =
                    windows_sys::Win32::NetworkManagement::IpHelper::IF_TYPE_SOFTWARE_LOOPBACK;
            }
        }
    }

    #[test]
    fn a_loopback_netmask_does_not_classify_external_ips_as_local() -> Result<(), AddrParseError> {
        for (loopback, netmask, external) in [
            ("127.0.0.1:0", "0.0.0.0", "192.0.2.1:0"),
            ("[::1]:0", "::", "[2001:db8::1]:0"),
        ] {
            let row = row(loopback.parse()?, 0, netmask.parse()?);
            let rows = std::slice::from_ref(&row);
            let external = external.parse()?;
            assert_eq!(classify(Some(rows), row.address), Some(Scope::Loopback));
            assert_eq!(classify(None, row.address), Some(Scope::Loopback));
            assert_eq!(classify(Some(rows), external), Some(Scope::External));
            assert_eq!(classify(None, external), None);
        }
        Ok(())
    }

    #[test]
    fn down_interfaces_do_not_supply_prefixes() -> Result<(), AddrParseError> {
        for (local, mask, remote, unmatched) in [
            (
                "192.0.2.1:0",
                "255.255.255.0",
                "192.0.2.2:1",
                Some(Scope::External),
            ),
            (
                "[2001:db8::1]:0",
                "ffff:ffff:ffff:ffff::",
                "[2001:db8::2]:1",
                Some(Scope::External),
            ),
            (
                "[fe80::1%7]:0",
                "ffff:ffff:ffff:ffff::",
                "[fe80::2%7]:1",
                None,
            ),
        ] {
            let mut row = row(local.parse()?, 7, mask.parse()?);
            let remote = remote.parse()?;
            assert_eq!(
                classify(Some(std::slice::from_ref(&row)), remote),
                Some(Scope::Local)
            );
            mark_down(&mut row);
            assert_eq!(
                classify(Some(std::slice::from_ref(&row)), remote),
                unmatched
            );
        }
        Ok(())
    }

    #[test]
    fn up_loopback_interface_aliases_keep_their_prefix_classification() -> Result<(), AddrParseError>
    {
        for (local, mask, remote) in [
            ("192.0.2.1:0", "255.255.255.0", "192.0.2.2:1"),
            (
                "[2001:db8::1]:0",
                "ffff:ffff:ffff:ffff::",
                "[2001:db8::2]:1",
            ),
        ] {
            let mut row = row(local.parse()?, 7, mask.parse()?);
            mark_loopback_interface(&mut row);
            // C skips literal loopback addresses rather than excluding the
            // interface. These aliases can still define a TRANSPORT LAN prefix.
            assert_eq!(
                classify(Some(std::slice::from_ref(&row)), remote.parse()?),
                Some(Scope::Local),
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn tentative_addresses_do_not_supply_prefixes() -> Result<(), AddrParseError> {
        use windows_sys::Win32::Networking::WinSock::IpDadStateTentative;
        for (local, mask, remote) in [
            ("192.0.2.1:0", "255.255.255.0", "192.0.2.2:1"),
            (
                "[2001:db8::1]:0",
                "ffff:ffff:ffff:ffff::",
                "[2001:db8::2]:1",
            ),
        ] {
            let mut row = row(local.parse()?, 7, mask.parse()?);
            let InterfaceState::Windows { dad_state, .. } = &mut row.state;
            *dad_state = IpDadStateTentative;
            assert_eq!(
                classify(Some(std::slice::from_ref(&row)), remote.parse()?),
                Some(Scope::External),
            );
        }
        Ok(())
    }

    #[test]
    fn link_local_prefix_only_matches_original_zone() -> Result<(), AddrParseError> {
        let mask = "ffff:ffff:ffff:ffff::".parse()?;
        for interface in [
            row("[fe80::1%7]:0".parse()?, 0, mask),
            row("[fe80::1]:0".parse()?, 7, mask),
        ] {
            let rows = Some(std::slice::from_ref(&interface));
            assert_eq!(classify(rows, "[fe80::2%7]:1".parse()?), Some(Scope::Local));
            assert_eq!(classify(rows, "[fe80::2%8]:1".parse()?), None);
            assert_eq!(classify(rows, "[fe80::2]:1".parse()?), None);
        }
        let conflicting = row("[fe80::1%7]:0".parse()?, 8, mask);
        let rows = Some(std::slice::from_ref(&conflicting));
        assert_eq!(classify(rows, "[fe80::2%7]:1".parse()?), None);
        assert_eq!(classify(rows, "[fe80::2%8]:1".parse()?), None);
        Ok(())
    }

    #[test]
    fn link_local_listener_uses_one_consistent_native_zone() -> Result<(), AddrParseError> {
        let mask = "ffff:ffff:ffff:ffff::".parse()?;
        let bound = "[fe80::42%7]:2086".parse()?;
        let wildcard = "[::]:2086".parse()?;
        for (raw, index, wildcard_source, exact_source) in [
            ("[fe80::42%7]:0", 7, Some(bound), Some(bound)),
            ("[fe80::42]:0", 7, Some(bound), Some(bound)),
            ("[fe80::42%7]:0", 0, Some(bound), Some(bound)),
            ("[fe80::42]:0", 0, None, None),
            (
                "[fe80::42%8]:0",
                8,
                Some("[fe80::42%8]:2086".parse()?),
                None,
            ),
            ("[fe80::42%7]:0", 8, None, None),
            ("[fe80::42%8]:0", 7, None, None),
        ] {
            let interface = row(raw.parse()?, index, mask);
            assert_eq!(
                interface.source_for_listener(wildcard),
                wildcard_source,
                "{raw}, index {index}"
            );
            assert_eq!(
                interface.source_for_listener(bound),
                exact_source,
                "{raw}, index {index}"
            );
        }
        Ok(())
    }

    #[test]
    fn link_local_selection_counts_usable_zones_rather_than_address_rows()
    -> Result<(), AddrParseError> {
        let mask = "ffff:ffff:ffff:ffff::".parse()?;
        let mut down = row("[fe80::3]:0".parse()?, 0, mask);
        let mut loopback = row("[fe80::4%8]:0".parse()?, 8, mask);
        mark_down(&mut down);
        mark_loopback_interface(&mut loopback);
        let ignored = [down, loopback, row("[2001:db8::1]:0".parse()?, 9, mask)];
        assert_eq!(select_link_local_zone(&ignored), Err(Error::Unavailable));

        let [down, loopback, global] = ignored;
        let rows = [
            down,
            row("[fe80::1%7]:0".parse()?, 0, mask),
            loopback,
            row("[fe80::2]:0".parse()?, 7, mask),
            global,
        ];
        assert_eq!(select_link_local_zone(&rows).map(|zone| zone.get()), Ok(7));
        Ok(())
    }

    #[test]
    fn link_local_selection_never_ignores_a_possible_second_zone() -> Result<(), AddrParseError> {
        let mask = "ffff:ffff:ffff:ffff::".parse()?;
        for (address, index) in [
            ("[fe80::1%8]:0", 8),
            ("[fe80::2]:0", 0),
            ("[fe80::2%7]:0", 8),
        ] {
            let mut rows = [
                row("[fe80::1%7]:0".parse()?, 7, mask),
                row(address.parse()?, index, mask),
            ];
            assert_eq!(select_link_local_zone(&rows), Err(Error::Conflict));
            rows.reverse();
            assert_eq!(select_link_local_zone(&rows), Err(Error::Conflict));
        }
        Ok(())
    }

    #[test]
    fn listeners_only_select_their_own_address_family_and_ip() -> Result<(), AddrParseError> {
        for (source, mask, wildcard, other_family, other_ip, expected) in [
            (
                "192.0.2.42:0",
                "255.255.255.0",
                "0.0.0.0:2086",
                "[::]:2086",
                "192.0.2.43:2086",
                "192.0.2.42:2086",
            ),
            (
                "[2001:db8::42]:0",
                "ffff:ffff:ffff:ffff::",
                "[::]:2086",
                "0.0.0.0:2086",
                "[2001:db8::43]:2086",
                "[2001:db8::42]:2086",
            ),
        ] {
            let interface = row(source.parse()?, 7, mask.parse()?);
            let expected = expected.parse()?;
            assert_eq!(
                interface.source_for_listener(wildcard.parse()?),
                Some(expected)
            );
            assert_eq!(interface.source_for_listener(expected), Some(expected));
            assert_eq!(interface.source_for_listener(other_family.parse()?), None);
            assert_eq!(interface.source_for_listener(other_ip.parse()?), None);
        }
        Ok(())
    }

    #[test]
    fn mapped_ipv4_uses_the_ipv4_loopback_and_prefix_rules() -> Result<(), AddrParseError> {
        assert_eq!(
            classify(None, "[::ffff:127.0.0.1]:1".parse()?),
            Some(Scope::Loopback)
        );
        let interface = row("192.0.2.1:0".parse()?, 7, "255.255.255.0".parse()?);
        assert_eq!(
            classify(
                Some(std::slice::from_ref(&interface)),
                "[::ffff:192.0.2.2]:1".parse()?
            ),
            Some(Scope::Local),
        );
        Ok(())
    }
}

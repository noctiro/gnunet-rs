//! Address plan shared by sources that configure a TUN interface.
use crate::configured::{Failure, settings::text};
use gnunet_config::Configuration;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) struct Addresses {
    ipv4: Ipv4Addr,
    mask: Ipv4Addr,
    ipv6: Ipv6Addr,
    prefix: u8,
}

impl Addresses {
    pub(super) fn read(c: &Configuration, exit: IpAddr) -> Result<Self, Failure> {
        let ipv4 = text(c, b"IPV4ADDR", "169.254.1.1")?.parse()?;
        let mask = text(c, b"IPV4MASK", "255.255.0.0")?.parse()?;
        let ipv6 = text(c, b"IPV6ADDR", "2001:db8::1")?.parse()?;
        let prefix = text(c, b"IPV6PREFIX", "126")?.parse()?;
        let mask_bits = u32::from(mask);
        if mask_bits.leading_ones() + mask_bits.trailing_zeros() != u32::BITS {
            return Err("DNS IPv4 mask must be contiguous".into());
        }
        if prefix > 128 {
            return Err("DNS IPV6PREFIX exceeds 128".into());
        }
        if exit == IpAddr::V4(ipv4) || exit == IpAddr::V6(ipv6) {
            return Err("DNS_EXIT must differ from interception interface addresses".into());
        }
        Ok(Self {
            ipv4,
            mask,
            ipv6,
            prefix,
        })
    }

    pub(super) const fn ipv4(&self) -> (Ipv4Addr, Ipv4Addr) {
        (self.ipv4, self.mask)
    }

    pub(super) const fn ipv6(&self) -> (Ipv6Addr, u8) {
        (self.ipv6, self.prefix)
    }
}

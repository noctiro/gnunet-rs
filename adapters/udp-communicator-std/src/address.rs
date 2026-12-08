//! Separate a TRANSPORT queue label from a checked native UDP destination.
use gnunet_service_runtime::network::{LinkLocalEndpoint, PortableEndpoint};
use gnunet_types::Error;
use std::net::SocketAddr;

/// A checked numeric CREATE label carries an IP and port. A link-local label
/// still needs a route supplied by the local socket owner.
pub(crate) enum QueueDestination {
    Portable(PortableEndpoint),
    LinkLocal(LinkLocalEndpoint),
}

impl QueueDestination {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let address = crate::transport::parse_address(bytes)?;
        if let SocketAddr::V6(v6) = address
            && v6.ip().is_unicast_link_local()
        {
            return LinkLocalEndpoint::new(v6).map(Self::LinkLocal);
        }
        PortableEndpoint::new(address).map(Self::Portable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::AddressText;
    use std::num::NonZeroU32;

    #[test]
    fn link_local_label_round_trips_without_native_scope() -> Result<(), Error> {
        let label = b"udp-[fe80::1]:2086";
        let QueueDestination::LinkLocal(link) = QueueDestination::parse(label)? else {
            return Err(Error::Malformed);
        };
        let zone = NonZeroU32::new(7).ok_or(Error::InvalidInput)?;
        let source = link.through(zone);
        assert_eq!(source.scope_id(), zone.get());
        assert_eq!(AddressText::new(source.into())?.bytes(), label);
        assert!(PortableEndpoint::new(source.into()).is_err());
        Ok(())
    }

    #[test]
    fn wire_labels_cannot_choose_a_zone() {
        for text in [
            b"udp-[fe80::1%7]:42".as_slice(),
            b"udp-[fe80::1%0]:42",
            b"udp-[fe80::1]:0",
            b"udp-[2001:db8::1%7]:42",
            b"udp-[::ffff:192.0.2.1]:42",
        ] {
            assert!(QueueDestination::parse(text).is_err());
        }
    }
}

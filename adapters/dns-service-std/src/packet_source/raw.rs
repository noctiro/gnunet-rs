//! Raw helper/TUN/capture decoding and reply framing at the physical boundary.
use super::input::{InputRefusal, OriginalInput, ReplyOwner};
use crate::{core::OwnedQuery, packet};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error as Fault;
use gnunet_wire::ip::Packet;
use tokio::time::Instant;

#[derive(Debug, Default)]
pub(super) enum Route {
    #[default]
    None,
    #[cfg(windows)]
    Captured(gnunet_native::windivert::ReplyAddress),
}
impl Route {
    fn has_interface_scope(&self) -> bool {
        match self {
            Self::None => false,
            #[cfg(windows)]
            Self::Captured(address) => address.has_interface_scope(),
        }
    }
}
/// A checked raw tuple retains its separate original native injection authority.
#[derive(Debug)]
pub(super) struct Reply {
    tuple: packet::ReplyTuple,
    #[cfg(dns_raw_sources)]
    pub route: Route,
}
impl Reply {
    #[cfg(any(test, dns_helper_source))]
    pub fn helper(&self, dns: &[u8], capacity: usize) -> Result<OwnedFrame, Fault> {
        self.encode(dns, packet::Framing::Helper, capacity)
    }
    #[cfg(any(test, windows, feature = "tun-device"))]
    pub fn packet(&self, dns: &[u8], capacity: usize) -> Result<OwnedFrame, Fault> {
        self.encode(dns, packet::Framing::Raw, capacity)
    }
    fn encode(
        &self,
        dns: &[u8],
        framing: packet::Framing,
        capacity: usize,
    ) -> Result<OwnedFrame, Fault> {
        let size = self.tuple.encoded_len(dns.len(), framing)?;
        if size > capacity {
            return Err(Fault::TooLarge);
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        bytes.try_reserve_exact(size).map_err(|_| Fault::Capacity)?;
        bytes.resize(size, 0);
        self.tuple.encode(dns, framing, &mut bytes)?;
        Ok(OwnedFrame::new(std::mem::take(&mut *bytes)))
    }
}
fn decode(
    parsed: Packet<'_>,
    route: Route,
    received_at: Instant,
) -> Result<OriginalInput, InputRefusal> {
    let (query, tuple) = packet::decode_parsed_query(parsed).map_err(|reason| InputRefusal {
        reason,
        non_dns_udp: packet::is_non_dns_udp(parsed),
    })?;
    if !tuple.raw_scope_supported(route.has_interface_scope()) {
        return Err(Fault::Unsupported.into());
    }
    Ok(OriginalInput::checked(
        OwnedQuery::copy_from(query)?,
        ReplyOwner::Raw(Reply {
            tuple,
            #[cfg(dns_raw_sources)]
            route,
        }),
        received_at,
    ))
}
#[cfg(any(test, dns_helper_source))]
impl OriginalInput {
    pub(crate) fn from_helper(frame: OwnedFrame) -> Result<Self, InputRefusal> {
        let received_at = Instant::now();
        decode(
            packet::decode_helper_packet(frame.bytes())?,
            Route::None,
            received_at,
        )
    }
}

/// Parse a TUN receive loan, retaining only the DNS body for later processing.
#[cfg(any(test, feature = "tun-device"))]
pub(super) fn device(raw: &[u8]) -> Result<OriginalInput, InputRefusal> {
    let received_at = Instant::now();
    decode(Packet::parse(raw)?, Route::None, received_at)
}

#[cfg(windows)]
pub(super) fn captured(
    packet: Packet<'_>,
    route: gnunet_native::windivert::ReplyAddress,
    received_at: Instant,
) -> Result<OriginalInput, InputRefusal> {
    decode(packet, Route::Captured(route), received_at)
}

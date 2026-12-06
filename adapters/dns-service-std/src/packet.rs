//! Raw DNS packet and official helper envelopes outside the DNS phase engine.
//!
//! Decoding borrows the original DNS body and checks real IP/UDP bounds,
//! checksums and query port. Reply tuples describe bytes, not native injection
//! authority; the host separately retains the original source and reply permit.
pub(crate) mod address;
mod helper;
mod query;
mod reply;

pub use gnunet_wire::ip::{Address, Family};
#[cfg(any(
    all(test, dns_packet_sources),
    dns_helper_source,
    all(
        feature = "helper-backend",
        any(target_os = "linux", target_os = "macos", target_os = "freebsd")
    )
))]
pub(crate) use helper::decode_helper_packet;
#[cfg(all(
    feature = "helper-backend",
    any(target_os = "linux", target_os = "macos", target_os = "freebsd")
))]
pub(crate) use helper::encode_checked_helper;
pub use helper::{HELPER_PREFIX, encode_helper, helper_packet};
#[cfg(dns_packet_sources)]
pub(crate) use query::DNS_PORT;
pub use query::{ReplyTuple, decode_helper_query, decode_query};
#[cfg(any(dns_raw_sources, all(test, dns_packet_sources)))]
pub(crate) use query::{decode_parsed_query, is_non_dns_udp};
pub use reply::Framing;

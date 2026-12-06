//! GNS authority, name and recursive record-processing ownership.
//!
//! Default builds allocate nothing. The `alloc` feature provides a bounded,
//! event-driven multi-query resolver; it performs cryptography itself and
//! issues original typed dependency effects, without sockets or a scheduler.
//! DNS and operating-system effects are explicit trust boundaries, never GNS
//! block authentication shortcuts. IPC framing belongs to `gnunet-client`.
#![no_std]
#![forbid(unsafe_code)]
pub mod assigned;
mod boxed;
mod expiry;
/// Fixed allocation-free GNS authentication and dependency ownership.
pub mod fixed;
pub use gnunet_gnscrypto::MAX_WIRE_BLOCK_SIZE;
#[cfg(feature = "alloc")]
pub use gnunet_gnscrypto::{OwnedSignedFrame, SignedFrame};
#[cfg(feature = "alloc")]
extern crate alloc;
mod names;
mod policy;
mod rdata;
pub use boxed::{BoxRegistry, BoxSelector};
pub use gnunet_gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType, ZoneKey};
pub use gnunet_types::Error;
pub use names::{Mapping, StartZone, select_start_zone, validate_name};
pub use policy::{DnsPolicy, Failure, Lookup, Origin, Policy};
#[cfg(feature = "alloc")]
mod records;
#[cfg(feature = "alloc")]
mod resolver;
#[cfg(feature = "alloc")]
pub use records::{Record, address_literal};
#[cfg(feature = "alloc")]
pub use resolver::{
    CACHE_REFRESH_THRESHOLD, CacheRefresh, DnsAttempt, DnsQuestion, Effect, EffectId, EffectKind,
    Instance, Limits, QueryId, RefreshCandidate, Resolver,
};

fn check_time(now: u64) -> Result<(), Error> {
    if now == u64::MAX {
        Err(Error::TimeUncertain)
    } else {
        Ok(())
    }
}

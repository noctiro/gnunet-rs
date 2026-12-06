//! Official DNS interception phases over validated DNS datagrams and original sources.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;
pub use gnunet_wire::official::dns::{self as wire, Decision};
/// Maximum local clients supported by the phase membership bitmap.
pub const MAX_CLIENTS: usize = u64::BITS as usize;
/// Largest DNS body fitting the official client callback and reply frames.
/// Native packet and socket encoders impose their own transport limits.
pub const MAX_DNS_BYTES: usize = wire::ReplyLimit::MAXIMUM.answer_bytes();

mod correlation;
pub use correlation::{
    gateway_reply_matches, questioned_reply_matches, response_matches_questions,
    validate_questioned_query,
};

mod query;
#[cfg(feature = "alloc")]
pub use query::OwnedQuery;
pub use query::Query;
mod engine;
#[cfg(feature = "alloc")]
pub use engine::Engine;
pub use engine::{
    CallbackWork, Client, Destination, Effect, FixedEngine, Instance, Limits, OutputPhase, Phase,
    PreparedReply, ProviderRound, Request, Resolve, Source, Work,
};

#[cfg(test)]
mod fixed_tests;
#[cfg(all(test, feature = "alloc"))]
mod model;

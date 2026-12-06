//! Public PILS identity observation and optional HELLO exchange commands.
#![forbid(unsafe_code)]
mod lifecycle;
mod program;
mod stdio;
pub use program::run;
/// Current official installed program, independent of stale peerinfo manuals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tool {
    /// Export/import/dump official signed public HELLOs.
    #[cfg(feature = "hello")]
    Hello,
    /// Observe public local identity from the real PILS MQ.
    Pils,
}

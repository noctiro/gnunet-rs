//! Windows named-pipe transport and child standard streams.
#[cfg(feature = "named-pipe")]
mod channel;
#[cfg(feature = "named-pipe")]
pub use channel::{
    ByteReader, ByteWriter, PipeConnection, PipeError, PipeListener, WriteSubmission,
};

#[cfg(feature = "child-stdio")]
mod stdio;
#[cfg(feature = "child-stdio")]
pub use stdio::{InputWriter, OutputReader};

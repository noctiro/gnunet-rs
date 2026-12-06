//! Original parent-control read direction on a qualified connection.
use gnunet_service_runtime::pipe::{ByteReader, PipeError};
use std::task::{Context, Poll};

/// Unique original parent-control read owner.
pub struct ControlReceiver {
    reader: ByteReader,
}
impl ControlReceiver {
    pub(super) fn new(reader: ByteReader) -> Self {
        Self { reader }
    }
    /// Read one actual signed control byte. EOF retires this direction only;
    /// canceled waits retain the original read operation and buffered input.
    pub fn poll_signal(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<i8>, PipeError>> {
        self.reader
            .poll_byte(cx)
            .map(|result| result.map(|byte| byte.map(|byte| byte as i8)))
    }
}

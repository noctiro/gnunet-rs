use super::{Expectation, Limits, Request, RequestHead, chunk, header_end};
use gnunet_types::Error;

/// The next event from one retained HTTP request prefix.
#[derive(Debug)]
pub enum RequestProgress<'a> {
    /// Append more bytes to the same prefix and resume.
    NeedInput,
    /// The validated head, before any body completion or dispatch.
    Head(RequestHead<'a>),
    /// The complete original request, excluding any pipelined suffix.
    Complete(Request<'a>),
}

#[derive(Debug)]
enum Phase {
    Header { search: usize },
    Contiguous { end: usize },
    Chunked { head: usize, cursor: chunk::Cursor },
    UnsupportedExpectation,
    Finished,
}

/// Scans one request as its original receive buffer grows. Holds no input bytes.
///
/// Feed the complete received prefix from the same stream each time. Previously
/// received bytes must remain unchanged, but the buffer can move. A validated
/// head is emitted once so the caller can decide admission or send an interim
/// response before asking for completion. Completion and errors end the scanner.
#[derive(Debug)]
pub struct RequestFramer {
    limits: Limits,
    phase: Phase,
    received: usize,
}

impl RequestFramer {
    /// Start framing one request under the given bounds without allocating.
    ///
    /// # Errors
    /// Returns `Error::InvalidInput` for invalid framing limits.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        limits.validate()?;
        Ok(Self {
            limits,
            phase: Phase::Header { search: 0 },
            received: 0,
        })
    }

    /// Resume scanning; call again with the same prefix after the head event.
    ///
    /// # Errors
    /// Rejects malformed or oversized framing, a shrinking prefix, or calls
    /// after the scanner has completed or returned an error.
    pub fn advance<'a>(&mut self, input: &'a [u8]) -> Result<RequestProgress<'a>, Error> {
        let result = self.scan(&input[..input.len().min(self.limits.wire_bytes)]);
        if result.is_err() {
            self.phase = Phase::Finished;
        }
        result
    }

    fn scan<'a>(&mut self, input: &'a [u8]) -> Result<RequestProgress<'a>, Error> {
        if matches!(self.phase, Phase::Finished) {
            return Err(Error::Closed);
        }
        if input.len() < self.received {
            return Err(Error::InvalidInput);
        }
        self.received = input.len();
        let complete = match &mut self.phase {
            Phase::Header { search } => {
                let end = match header_end(input, self.limits.header_bytes, search) {
                    Ok(end) => end,
                    Err(Error::Truncated) => return Ok(RequestProgress::NeedInput),
                    Err(error) => return Err(error),
                };
                let head = RequestHead::parse_prefix(input, end, self.limits)?;
                self.phase = if head.expectation() == Expectation::Unsupported {
                    Phase::UnsupportedExpectation
                } else if let Some(end) = head.contiguous_end() {
                    Phase::Contiguous { end }
                } else {
                    Phase::Chunked {
                        head: end,
                        cursor: chunk::Cursor::default(),
                    }
                };
                return Ok(RequestProgress::Head(head));
            }
            Phase::Contiguous { end } => input.len() >= *end,
            Phase::Chunked { head, cursor } => {
                match cursor.advance(&input[*head..], self.limits, |_| {}) {
                    Ok(_) => true,
                    Err(Error::Truncated) => false,
                    Err(error) => return Err(error),
                }
            }
            Phase::UnsupportedExpectation => return Err(Error::Unsupported),
            Phase::Finished => return Err(Error::Closed),
        };
        if complete {
            // Validate the complete borrowed request from the supplied bytes.
            // The scanner's offsets are only a hint that the prefix is ready.
            let request = Request::parse(input, self.limits)?;
            self.phase = Phase::Finished;
            Ok(RequestProgress::Complete(request))
        } else if input.len() == self.limits.wire_bytes {
            Err(Error::TooLarge)
        } else {
            Ok(RequestProgress::NeedInput)
        }
    }
}

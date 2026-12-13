//! Foreground output with an actual write cursor, not a worker queue receipt.
use gnunet_service_runtime::clock::{Bounds, RuntimeClock};
use std::{
    error::Error,
    fmt,
    future::Future,
    io::{self, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

#[cfg(test)]
mod tests;

type Failure = Box<dyn Error>;

#[derive(Debug)]
struct OutputFailure {
    command: &'static str,
    original: Failure,
    accepted: usize,
    total: usize,
    phase: &'static str,
}

impl fmt::Display for OutputFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} stdout {} failed after {}/{} bytes accepted: {}",
            self.command, self.phase, self.accepted, self.total, self.original
        )
    }
}

impl Error for OutputFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.original.as_ref())
    }
}

/// One caller-driven stdout record. Admission freezes the bytes until a successful
/// flush. The command owns its format; the byte budget includes spare capacity.
pub struct StdoutRecord {
    command: &'static str,
    timeout: Duration,
    limit: usize,
    original: Bounds,
    clock: Arc<dyn RuntimeClock>,
    bytes: Vec<u8>,
    at: usize,
    hard: Option<Instant>,
    wait: Option<Pin<Box<Sleep>>>,
}

impl StdoutRecord {
    /// Reject zero or unrepresentable per-record timeouts before any output.
    pub fn new(
        command: &'static str,
        timeout: Duration,
        limit: usize,
        original: Bounds,
        clock: Arc<dyn RuntimeClock>,
    ) -> Result<Self, Failure> {
        if timeout.is_zero() || Instant::now().checked_add(timeout).is_none() {
            return Err(format!("invalid {command} output timeout").into());
        }
        Ok(Self {
            command,
            timeout,
            limit,
            original,
            clock,
            bytes: Vec::new(),
            at: 0,
            hard: None,
            wait: None,
        })
    }

    /// Whether bytes or the final flush still need to be delivered.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.hard.is_some()
    }

    fn check(&self) -> Result<(), Failure> {
        let hard = self.hard.unwrap_or(self.original.hard());
        if Instant::now() >= hard {
            return Err(format!("{} original stdout/native deadline expired", self.command).into());
        }
        let now = self.clock.sample()?.now.as_micros();
        if Instant::now() >= hard || now >= self.original.expires() {
            return Err(format!(
                "{} original stdout/canonical deadline expired",
                self.command
            )
            .into());
        }
        Ok(())
    }

    /// Reserve an exact record for immediate in-place encoding. Encoding counts
    /// against the output timeout. Reuse the previous flushed record's storage.
    pub fn reserve(&mut self, length: usize) -> Result<&mut [u8], Failure> {
        if self.pending() {
            return Err(format!("{} original stdout result is still pending", self.command).into());
        }
        self.check()?;
        if length > self.limit {
            return Err(format!(
                "{} original stdout result exceeds resource limit",
                self.command
            )
            .into());
        }
        self.bytes.try_reserve_exact(length)?;
        if self.bytes.capacity() > self.limit {
            return Err(format!(
                "{} actual stdout retained capacity exceeds resource limit",
                self.command
            )
            .into());
        }
        self.start("target")?;
        self.bytes.resize(length, 0);
        Ok(&mut self.bytes)
    }

    /// Build an owned result under the original operation deadline. The encoder
    /// must respect its byte limit before allocating. Recheck both clocks before
    /// starting the narrower output timeout and taking ownership of the result.
    pub fn submit(
        &mut self,
        encode: impl FnOnce(usize) -> Result<Vec<u8>, Failure>,
    ) -> Result<(), Failure> {
        if self.pending() {
            return Err(format!("original {} stdout is still pending", self.command).into());
        }
        self.check()?;
        self.bytes = Vec::new();
        let bytes = encode(self.limit)?;
        self.check()?;
        if bytes.capacity() > self.limit {
            return Err(format!("{} stdout exceeds its retained byte budget", self.command).into());
        }
        self.start("deadline")?;
        self.bytes = bytes;
        Ok(())
    }

    fn start(&mut self, target: &str) -> Result<(), Failure> {
        self.hard = Some(
            Instant::now()
                .checked_add(self.timeout)
                .ok_or_else(|| format!("{} stdout {target} overflow", self.command))?
                .min(self.original.hard()),
        );
        Ok(())
    }

    fn failure(&self, original: Failure, phase: &'static str) -> Failure {
        Box::new(OutputFailure {
            command: self.command,
            original,
            accepted: self.at,
            total: self.bytes.len(),
            phase,
        })
    }

    fn io_failure(
        &mut self,
        error: io::Error,
        phase: &'static str,
        cx: &mut Context<'_>,
    ) -> Poll<Result<bool, Failure>> {
        match error.kind() {
            io::ErrorKind::WouldBlock => {
                let hard = self.hard.unwrap_or(self.original.hard());
                let until = Instant::now()
                    .checked_add(Duration::from_millis(10))
                    .unwrap_or(hard)
                    .min(hard);
                let wait = match &mut self.wait {
                    Some(wait) => {
                        wait.as_mut().reset(until);
                        wait
                    }
                    None => self.wait.insert(Box::pin(tokio::time::sleep_until(until))),
                };
                if wait.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            io::ErrorKind::Interrupted => Poll::Ready(Ok(false)),
            _ => Poll::Ready(Err(self.failure(Box::new(error), phase))),
        }
    }

    /// Attempt at most 512 bytes and the final flush. `Ok(true)` means flushed;
    /// `Ok(false)` yields the turn. A synchronous call cannot be preempted, so
    /// late returns report the bytes actually accepted before expiry was observed.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, Failure>> {
        self.poll_to(cx, &mut io::stdout())
    }

    fn poll_to(
        &mut self,
        cx: &mut Context<'_>,
        writer: &mut impl Write,
    ) -> Poll<Result<bool, Failure>> {
        if !self.pending() {
            return Poll::Pending;
        }
        self.check().map_err(|error| self.failure(error, "guard"))?;
        if let Some(wait) = &mut self.wait
            && !wait.is_elapsed()
            && wait.as_mut().poll(cx).is_pending()
        {
            return Poll::Pending;
        }
        if self.at < self.bytes.len() {
            let until = self.at.saturating_add(512).min(self.bytes.len());
            match writer.write(&self.bytes[self.at..until]) {
                Err(error) => return self.io_failure(error, "write", cx),
                Ok(0) => return self.io_failure(io::ErrorKind::WriteZero.into(), "write", cx),
                Ok(count) if count <= until - self.at => self.at += count,
                Ok(_) => {
                    return Poll::Ready(Err(
                        self.failure("invalid actual stdout byte count".into(), "write")
                    ));
                }
            }
            self.check()
                .map_err(|error| self.failure(error, "post-write guard"))?;
        }
        if self.at < self.bytes.len() {
            return Poll::Ready(Ok(false));
        }
        if let Err(error) = writer.flush() {
            return self.io_failure(error, "flush", cx);
        }
        self.check()
            .map_err(|error| self.failure(error, "post-flush guard"))?;
        self.hard = None;
        self.wait = None;
        self.bytes.clear();
        self.at = 0;
        Poll::Ready(Ok(true))
    }

    /// Report the original cursor on cancellation without further I/O.
    #[must_use]
    pub fn abandoned(&self) -> Option<Failure> {
        self.pending().then(|| {
            self.failure(
                "original output abandoned without extra IO".into(),
                "retirement",
            )
        })
    }
}

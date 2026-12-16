//! A single bounded output window. Encoders publish complete groups immediately;
//! decoders keep a private prefix until the entire input has been validated.
use super::{Descriptor, Facts, Mode, Problem, Signals, Spool, count};
use gnunet_types::base32;
use std::{future::poll_fn, io, task::Poll};

enum Destination<'a> {
    Stdout(&'a mut Descriptor),
    Private(&'a mut Spool),
}

impl Destination<'_> {
    // Both routes must observe the same cancellation and partial-write rules.
    // A private write is never included in the externally delivered byte count.
    async fn write_all(
        mut self,
        signals: &mut Signals,
        facts: &mut Facts,
        mut bytes: &[u8],
    ) -> Result<(), Problem> {
        while !bytes.is_empty() {
            let n = poll_fn(|cx| {
                signals.check(cx, facts)?;
                let (step, counter, code, zero) = match &mut self {
                    Self::Stdout(out) => (
                        out.write(cx, bytes),
                        &mut facts.stdout_bytes,
                        4,
                        "zero stdout write",
                    ),
                    Self::Private(spool) => (
                        Poll::Ready(spool.write(bytes)),
                        &mut facts.spool_bytes,
                        5,
                        "zero private spool write",
                    ),
                };
                match step {
                    Poll::Ready(Ok(0)) => Poll::Ready(Err(Problem::message(code, zero))),
                    Poll::Ready(Ok(n)) => {
                        count(counter, n)?;
                        Poll::Ready(Ok(n))
                    }
                    Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Err(Problem::new(code, e))),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await?;
            bytes = &bytes[n..];
            tokio::task::yield_now().await;
        }
        Ok(())
    }
}

/// The outer driver retains ownership of the original handles, even if a
/// partially successful spool creation or a later transfer must be retired.
pub(super) struct Output<'a> {
    mode: Mode,
    stdout: &'a mut Descriptor,
    spool: &'a mut Option<Spool>,
    window: &'a mut [u8],
    buffered: usize,
}

impl<'a> Output<'a> {
    pub(super) fn new(
        mode: Mode,
        stdout: &'a mut Descriptor,
        spool: &'a mut Option<Spool>,
        window: &'a mut [u8],
    ) -> Self {
        Self {
            mode,
            stdout,
            spool,
            window,
            buffered: 0,
        }
    }

    pub(super) const fn input_group(&self) -> usize {
        match self.mode {
            Mode::Decode => 8,
            Mode::Encode => 5,
        }
    }

    pub(super) async fn push(
        &mut self,
        input: &[u8],
        signals: &mut Signals,
        facts: &mut Facts,
    ) -> Result<(), Problem> {
        match self.mode {
            Mode::Encode => {
                let n = base32::encode(input, self.window).map_err(|e| Problem::new(1, e))?;
                Destination::Stdout(self.stdout)
                    .write_all(signals, facts, &self.window[..n])
                    .await
            }
            Mode::Decode => {
                let size = base32::decoded_len(input.len()).map_err(|e| Problem::new(3, e))?;
                if size > self.window.len() - self.buffered {
                    self.spill(signals, facts).await?;
                }
                let end = self.buffered + size;
                base32::decode_exact(input, &mut self.window[self.buffered..end])
                    .map_err(|e| Problem::new(3, e))?;
                self.buffered = end;
                Ok(())
            }
        }
    }

    async fn spill(&mut self, signals: &mut Signals, facts: &mut Facts) -> Result<(), Problem> {
        if self.spool.is_none() {
            poll_fn(|cx| {
                signals.check(cx, facts)?;
                let result = Spool::create(self.spool);
                facts.spool_created |= self.spool.is_some();
                Poll::Ready(result.map_err(|e| Problem::new(5, e)))
            })
            .await?;
        }
        let file = self
            .spool
            .as_mut()
            .ok_or_else(|| Problem::message(5, "spool owner absent"))?;
        Destination::Private(file)
            .write_all(signals, facts, &self.window[..self.buffered])
            .await?;
        self.buffered = 0;
        Ok(())
    }

    /// Called only after EOF and successful validation. Empty windows (including
    /// streaming encodes) do not acquire or write an output route.
    pub(super) async fn finish(
        self,
        signals: &mut Signals,
        facts: &mut Facts,
    ) -> Result<(), Problem> {
        let tail = &self.window[..self.buffered];
        let Some(file) = self.spool.as_mut() else {
            return Destination::Stdout(self.stdout)
                .write_all(signals, facts, tail)
                .await;
        };
        Destination::Private(file)
            .write_all(signals, facts, tail)
            .await?;
        poll_fn(|cx| {
            signals.check(cx, facts)?;
            Poll::Ready(file.rewind().map_err(|e| Problem::new(5, e)))
        })
        .await?;
        let mut delivered = 0;
        loop {
            let n = poll_fn(|cx| {
                signals.check(cx, facts)?;
                match file.read(self.window) {
                    Ok(n) => Poll::Ready(Ok(n)),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Err(e) => Poll::Ready(Err(Problem::new(5, e))),
                }
            })
            .await?;
            if n == 0 {
                break;
            }
            count(&mut delivered, n)?;
            Destination::Stdout(self.stdout)
                .write_all(signals, facts, &self.window[..n])
                .await?;
        }
        if delivered != facts.spool_bytes {
            return Err(Problem::message(5, "private spool extent changed"));
        }
        Ok(())
    }
}

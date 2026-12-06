//! Original byte cursors and independent TCP half-close propagation.
use super::{ApplicationDelivery, ApplicationWrite, Opening, Phase, TcpRelay};
use gnunet_apple_dns_proxy::{MAX_TCP_CHUNK_BYTES, TcpRead};
use std::{
    io,
    num::NonZeroUsize,
    task::{Context, Poll},
};
use tokio::time::Instant;

impl TcpRelay {
    pub(super) fn step(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if self.closing {
            let _open = self.flow.poll_open(cx);
            let _read = self.flow.poll_read(cx);
            if let Poll::Ready(Some(result)) = self.flow.poll_write(cx)
                && let Some(write) = self.application_write.take()
                && result.is_ok()
            {
                self.record_application_write(write, true);
            }
            if !self.flow_retired
                && let Poll::Ready(retirement) = self.flow.poll_retirement(cx)
            {
                self.report.retirement = Some(retirement);
                self.flow_retired = true;
            }
            if !self.upstream_retired
                && let Poll::Ready(retirement) = self.upstream.poll_retirement(cx)
            {
                self.report.upstream_retirement = retirement;
                self.upstream_retired = true;
            }
            if self.flow_retired && self.upstream_retired {
                self.stopped = true;
                return Ok(true);
            }
            return Ok(false);
        }
        if let Phase::Opening(opening, open_until) = self.phase {
            if matches!(opening, Opening::Application) {
                match self.flow.poll_open(cx) {
                    Poll::Ready(Some(result)) => {
                        result?;
                        self.phase = Phase::Opening(Opening::Upstream, open_until);
                    }
                    Poll::Ready(None) => {
                        return Err(io::Error::other("missing TCP open completion"));
                    }
                    Poll::Pending if Instant::now() < open_until => return Ok(false),
                    Poll::Pending => return Err(timeout("native TCP flow opening expired")),
                }
            }
            if Instant::now() >= open_until {
                if self.upstream.next_binding_check().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "TCP flow's original application interface was not supplied before the opening deadline",
                    ));
                }
                return Err(timeout("native TCP flow opening expired"));
            }
            if let Poll::Ready(result) = self.upstream.poll_open(&mut self.flow, open_until, cx) {
                result?;
                if Instant::now() >= open_until {
                    return Err(timeout("native TCP flow opening expired"));
                }
                self.activity();
                return Ok(true);
            }
            return Ok(false);
        }
        // Completion polling always precedes new work and deadline refusal.
        if let Some(write) = self.application_write
            && let Poll::Ready(Some(result)) = self.flow.poll_write(cx)
        {
            self.application_write = None;
            let expired = Instant::now() >= write.until;
            result?;
            self.record_application_write(write, expired);
            if expired {
                return Err(timeout("native TCP write completed after deadline"));
            }
            self.activity();
            return Ok(true);
        }
        let now = Instant::now();
        if now >= self.phase.deadline()
            || self
                .application_write
                .is_some_and(|write| now >= write.until)
            || self.shutdown_until.is_some_and(|until| now >= until)
            || self
                .from_flow
                .as_ref()
                .is_some_and(|chunk| now >= chunk.until)
        {
            return Err(timeout("TCP relay original operation expired"));
        }
        if self.report.application_eof
            && self.report.upstream_eof
            && self.upstream_half_closed
            && self.application_write.is_none()
            && self.from_flow.is_none()
        {
            self.close();
            return Ok(true);
        }
        for from_application in [self.turn, !self.turn] {
            let progressed = if from_application {
                self.application_to_upstream(cx)?
            } else {
                self.upstream_to_application(cx)?
            };
            if progressed {
                self.turn = !from_application;
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn application_to_upstream(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if let Some(chunk) = &mut self.from_flow {
            let stream = &mut self.upstream;
            match chunk.poll_write(self.limits.buffer_bytes, |bytes| {
                stream.poll_write(cx, bytes)
            }) {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Ready(Ok(bytes)) => {
                    self.report.application_to_upstream = self
                        .report
                        .application_to_upstream
                        .saturating_add(bytes as u64);
                    if chunk.is_drained() {
                        self.from_flow = None;
                    }
                    self.activity();
                    return Ok(true);
                }
            }
        }
        if self.report.application_eof {
            if self.upstream_half_closed {
                return Ok(false);
            }
            self.shutdown_until
                .get_or_insert_with(|| Instant::now() + self.limits.write_timeout);
            let stream = &mut self.upstream;
            return match stream.poll_shutdown(cx) {
                Poll::Pending => Ok(false),
                Poll::Ready(result) => {
                    result?;
                    self.upstream_half_closed = true;
                    self.shutdown_until = None;
                    self.activity();
                    Ok(true)
                }
            };
        }
        if !self.reading_flow {
            // Apple controls this read's delivered length. Bound the native
            // delivery separately from the smaller upstream write windows.
            self.flow.begin_read(MAX_TCP_CHUNK_BYTES)?;
            self.reading_flow = true;
        }
        match self.flow.poll_read(cx) {
            Poll::Ready(Some(result)) => {
                self.reading_flow = false;
                match result? {
                    TcpRead::End => {
                        self.report.application_eof = true;
                        self.flow.close_read();
                    }
                    TcpRead::Data(bytes) => {
                        self.from_flow = Some(ApplicationDelivery {
                            bytes,
                            written: 0,
                            until: Instant::now() + self.limits.write_timeout,
                        });
                    }
                }
                self.activity();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    fn upstream_to_application(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        if self.application_write.is_some() || self.report.upstream_eof {
            return Ok(false);
        }
        let flow = &mut self.flow;
        let write_timeout = self.limits.write_timeout;
        let result = self
            .upstream
            .poll_chunk(cx, self.limits.buffer_bytes, |chunk| {
                let Some(bytes) = NonZeroUsize::new(chunk.len()) else {
                    return Ok(None);
                };
                // The native write owns its copy before returning from admission.
                flow.begin_write(chunk)?;
                Ok(Some(ApplicationWrite {
                    bytes,
                    until: Instant::now() + write_timeout,
                }))
            });
        let Poll::Ready(write) = result else {
            return Ok(false);
        };
        if let Some(write) = write? {
            self.application_write = Some(write);
        } else {
            self.report.upstream_eof = true;
            self.flow.close_write();
        }
        self.activity();
        Ok(true)
    }
    fn record_application_write(&mut self, write: ApplicationWrite, late: bool) {
        self.report.upstream_to_application = self
            .report
            .upstream_to_application
            .saturating_add(write.bytes.get() as u64);
        self.report.late_application_write_accepted |= late;
    }
}
fn timeout(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

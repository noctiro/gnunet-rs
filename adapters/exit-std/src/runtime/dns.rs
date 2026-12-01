//! Bounded actual original literal-resolver UDP jobs. Fresh owned sockets avoid
//! reassigning an old query's socket/transaction ID to another job generation.
use super::*;
use questions::Questions;
use socket2::{Domain, Protocol, Socket, Type};
use std::net::Ipv4Addr;
use tokio::{io::ReadBuf, net::UdpSocket};

mod questions;

pub(super) struct DnsJob {
    job: core::Dns,
    flow: Flow,
    questions: Questions,
    socket: Option<UdpSocket>,
    until: Instant,
    // None means a due send already registered its socket waker.
    next_send: Option<Instant>,
    written: bool,
    response: Option<Vec<u8>>,
}

impl DnsJob {
    pub(super) fn wake_at(&self) -> Instant {
        match self.next_send {
            Some(send) if self.response.is_none() => self.until.min(send),
            _ => self.until,
        }
    }
}

fn socket(server: SocketAddr) -> io::Result<UdpSocket> {
    let (domain, local) = match server {
        SocketAddr::V4(_) => (Domain::IPV4, SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
        SocketAddr::V6(_) => (Domain::IPV6, SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))),
    };
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if server.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_nonblocking(true)?;
    s.bind(&local.into())?;
    let standard: std::net::UdpSocket = s.into();
    UdpSocket::from_std(standard)
}
fn same(a: SocketAddr, b: SocketAddr) -> bool {
    match (a, b) {
        (SocketAddr::V4(a), SocketAddr::V4(b)) => a == b,
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            a.ip() == b.ip() && a.port() == b.port() && a.scope_id() == b.scope_id()
        }
        _ => false,
    }
}
impl<'cfg, 'id, 'slots, E: Entropy> Driver<'cfg, 'id, 'slots, E> {
    pub(super) fn dns_start(
        &mut self,
        flow: Flow,
        job: core::Dns,
        expires: MonoInstant,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let prepared = (|| {
            self.resolver.ok_or(Fault::Unavailable)?;
            let query = self.engine.dns_query(&job)?;
            if query.len() > self.limits.dns_bytes {
                return Err(Fault::TooLarge);
            }
            let questions = Questions::new(query, self.limits.dns_questions)?;
            let until = self.until(now, expires, None)?;
            if self.dns_jobs.is_full() {
                return Err(Fault::Capacity);
            }
            if self.dns_buffer.is_empty() {
                self.dns_buffer = buffer(
                    self.limits
                        .dns_bytes
                        .checked_add(1)
                        .ok_or(Fault::Overflow)?,
                )?;
            }
            Ok((questions, until))
        })();
        let failure = match prepared {
            Ok((questions, until)) => match self.dns_jobs.reserve_entry() {
                Ok(entry) => {
                    entry.insert(DnsJob {
                        job,
                        flow,
                        questions,
                        socket: None,
                        until,
                        next_send: Some(Instant::now()),
                        written: false,
                        response: None,
                    });
                    return Ok(());
                }
                Err(fault) => fault,
            },
            Err(fault) => fault,
        };
        self.engine.dns_retired(&job, Some(failure))?;
        observe(Event::DnsFailed {
            job,
            error: failure.into(),
        });
        Ok(())
    }
    pub(super) fn dns_cancel(
        &mut self,
        job: &core::Dns,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let slot = self
            .dns_jobs
            .iter()
            .find_map(|(slot, d)| (&d.job == job).then_some(slot));
        if let Some(slot) = slot {
            self.cancel_dns(slot, None, observe)
        } else {
            self.engine.dns_retired(job, None)?;
            Ok(())
        }
    }
    pub(super) fn cancel_dns(
        &mut self,
        slot: PackedSlot,
        failure: Option<Error>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let mut d = self.take_dns_job(slot)?;
        drop(d.socket.take());
        d.response = None;
        let fault = failure.as_ref().map(|e| match e {
            Error::Core(e) => *e,
            _ => Fault::Io,
        });
        self.engine.dns_retired(&d.job, fault)?;
        if let Some(error) = failure {
            observe(Event::DnsFailed { job: d.job, error });
        }
        Ok(())
    }
    pub(super) fn expire_dns(
        &mut self,
        now: Instant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let expired = self
            .dns_jobs
            .ordered_from(0)
            .find_map(|(slot, job)| (now >= job.until).then_some(slot));
        if let Some(slot) = expired {
            self.cancel_dns(slot, Some(Fault::Deadline.into()), observe)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn take_dns_job(&mut self, slot: PackedSlot) -> Result<DnsJob, Fault> {
        let job = self
            .dns_jobs
            .remove_retaining_initial_capacity(slot)
            .ok_or(Fault::Stale)?;
        self.dns_jobs.reclaim_sparse_capacity();
        Ok(job)
    }

    fn finish_dns_reply(
        &mut self,
        slot: PackedSlot,
        result: Result<Flow, Fault>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Progress, Error> {
        match result {
            Ok(_) => {
                let d = self.take_dns_job(slot)?;
                drop(d.socket);
                self.report.dns_replies = self.report.dns_replies.saturating_add(1);
            }
            Err(e) => self.cancel_dns(slot, Some(e.into()), observe)?,
        }
        Ok(Progress::Activity)
    }
    fn dns_job(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let d = self.dns_jobs.get(slot).ok_or(Fault::Stale)?;
        let info = self.engine.info(&d.flow)?;
        if info.closing || (info.peer_closed && d.written) {
            // A gone peer needs only the real original query-write receipt,
            // never a DNS response. Retire this exact socket before admitting
            // another held inner query on the same flow.
            self.cancel_dns(slot, None, observe)?;
            return Poll::Ready(Ok(Progress::Activity));
        }
        if let Some(response) = &d.response {
            let result = self.engine.dns_reply(&d.job, response, now);
            if result == Err(Fault::WouldBlock) {
                return Poll::Pending;
            }
            return Poll::Ready(self.finish_dns_reply(slot, result, observe));
        }
        let resolver = self.resolver.ok_or(Fault::Unavailable)?;
        if d.socket.is_none() {
            match socket(resolver.server) {
                Ok(s) => {
                    let d = self.dns_jobs.get_mut(slot).ok_or(Fault::Stale)?;
                    d.socket = Some(s);
                    self.engine.dns_admitted(&d.job)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Err(e) => {
                    self.cancel_dns(slot, Some(e.into()), observe)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        let d = self.dns_jobs.get_mut(slot).ok_or(Fault::Stale)?;
        let s = d.socket.as_ref().ok_or(Fault::Stale)?;
        // Real responses remain readable before a due retry. A previous query
        // can never select this socket, and endpoint/id/questions are checked.
        let mut read = ReadBuf::new(&mut self.dns_buffer);
        match s.poll_recv_from(cx, &mut read) {
            Poll::Pending => {}
            Poll::Ready(Err(e)) => {
                self.cancel_dns(slot, Some(e.into()), observe)?;
                return Poll::Ready(Ok(Progress::Activity));
            }
            Poll::Ready(Ok(source)) => {
                let data = read.filled();
                let matches = d.written
                    && data.len() <= self.limits.dns_bytes
                    && same(source, resolver.server)
                    && d.questions
                        .matches_reply(self.engine.dns_query(&d.job)?, data)
                        .unwrap_or(false);
                if matches {
                    match self.engine.dns_reply(&d.job, data, now) {
                        Err(Fault::WouldBlock) => {
                            let mut response = Vec::new();
                            response
                                .try_reserve_exact(data.len())
                                .map_err(|_| Fault::Capacity)?;
                            response.extend_from_slice(data);
                            d.response = Some(response);
                        }
                        result => return Poll::Ready(self.finish_dns_reply(slot, result, observe)),
                    }
                } else {
                    observe(Event::DnsDiscarded {
                        job: d.job.clone(),
                        source,
                    });
                }
                return Poll::Ready(Ok(Progress::Activity));
            }
        }
        if d.next_send.is_none_or(|send| Instant::now() >= send) {
            let query = self.engine.dns_query(&d.job)?;
            match s.poll_send_to(cx, query, resolver.server) {
                Poll::Pending => d.next_send = None,
                Poll::Ready(Err(e)) => {
                    self.cancel_dns(slot, Some(e.into()), observe)?;
                    return Poll::Ready(Ok(Progress::Activity));
                }
                Poll::Ready(Ok(n)) => {
                    if n != query.len() {
                        self.cancel_dns(slot, Some(Fault::OutcomeUnknown.into()), observe)?;
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                    if !d.written {
                        self.engine.dns_written(&d.job)?;
                        d.written = true;
                    }
                    d.next_send = Some(
                        Instant::now()
                            .checked_add(resolver.retry)
                            .ok_or(Fault::Overflow)?,
                    );
                    self.report.dns_written = self.report.dns_written.saturating_add(1);
                    return Poll::Ready(Ok(Progress::Activity));
                }
            }
        }
        Poll::Pending
    }
    pub(super) fn poll_dns(
        &mut self,
        cx: &mut Context<'_>,
        now: MonoInstant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let mut round = self.dns_jobs.round_from(self.dns_cursor);
        while let Some(slot) = round.next(&self.dns_jobs) {
            let result = self.dns_job(cx, slot, now, observe);
            if result.is_ready() {
                self.dns_cursor = slot.after();
                return result;
            }
        }
        Poll::Pending
    }
}

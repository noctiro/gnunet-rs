//! One physical peer owner; process services and routing live in Communicator.
pub(crate) mod input;

use crate::manager::{Connect, HandshakeBounds, PendingSend, Send};
use crate::{Activity, HostError};
use gnunet_service_runtime::connection::Connection;
use gnunet_tcp_communicator_core::session::{Phase, Session, Time, WriteResult};
use gnunet_types::{Entropy, Error};
use std::{
    collections::VecDeque,
    io,
    task::{Context, Poll},
};

pub(crate) enum Carrier<'a> {
    Connecting(Connect<'a>),
    Connected(Connection),
    Closed,
}

impl<'a> From<Connect<'a>> for Carrier<'a> {
    fn from(attempt: Connect<'a>) -> Self {
        Self::Connecting(attempt)
    }
}

impl From<Connection> for Carrier<'_> {
    fn from(connection: Connection) -> Self {
        Self::Connected(connection)
    }
}

pub(crate) struct Peer<'a> {
    pub core: Box<Session<'a>>,
    pub carrier: Carrier<'a>,
    pub address: Vec<u8>,
    pub network: u32,
    pub qid: u32,
    pub queue: bool,
    pub reannounce: bool,
    pub input: Option<input::Pending>,
    pub initial: Option<HandshakeBounds>,
    pub pending_send: Option<Send>,
    pub sends: VecDeque<PendingSend>,
}
impl Peer<'_> {
    pub(crate) fn trim_idle_storage(&mut self, scratch: &mut input::Scratch) {
        self.core.trim_idle_record_storage();
        if let Some(input) = &mut self.input {
            input.trim_idle(scratch);
        }
    }

    pub(crate) fn settle_proto(&mut self, now: u64) {
        // Capture successful establishment in the SAME original progress turn,
        // before the caller can suspend. Crossing either original bound leaves
        // the guard live so the next pre-IO check really closes this socket.
        if self.core.phase() == Phase::Established
            && self.initial.is_some_and(|bounds| bounds.check(now).is_ok())
        {
            self.initial = None;
        }
    }
    pub(crate) fn expire_proto(&mut self) -> HostError {
        // Actual original socket/future drops before reporting failure. Core
        // native_lost still leaves its ordinary service/credit cleanup to drive.
        self.close_carrier();
        self.initial = None;
        self.core.native_lost();
        Error::Deadline.into()
    }

    pub(crate) fn close_carrier(&mut self) {
        self.carrier = Carrier::Closed;
        self.input = None;
    }

    pub(crate) fn poll_connect(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Activity, HostError>> {
        let Carrier::Connecting(connect) = &mut self.carrier else {
            return Poll::Pending;
        };
        let result = std::task::ready!(connect.as_mut().poll(cx));
        match result {
            Ok(connection) => {
                self.carrier = Carrier::Connected(connection);
                Poll::Ready(Ok(Activity::Io))
            }
            Err(error) => {
                self.close_carrier();
                self.core.native_lost();
                Poll::Ready(Err(HostError::Peer(error)))
            }
        }
    }

    pub(crate) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        scratch: &mut input::Scratch,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Activity, HostError>> {
        if matches!(
            self.core.phase(),
            Phase::Closing | Phase::Detached | Phase::Closed
        ) {
            return Poll::Pending;
        }
        if let Some(input) = &mut self.input {
            match self.core.ingest(input.bytes(), time, entropy) {
                Ok(n) if n > 0 => {
                    if input.consume(n, scratch) {
                        self.input = None;
                    }
                    return Poll::Ready(Ok(Activity::Parsed));
                }
                Ok(_) => {}
                Err(e) => return Poll::Ready(Err(e.into())),
            }
        }
        // The KX reader checks its original deadline before recv; ordinary readers run
        // actual recv first, then the source remaining-time branch below.
        if self.core.phase() == Phase::Initial {
            self.core.tick(time.now);
        }
        if self.core.read_interest()
            && self.input.is_none()
            && let Carrier::Connected(peer) = &mut self.carrier
        {
            match scratch.poll_read(cx, peer) {
                Poll::Ready(Ok(input)) => {
                    if input.is_some() {
                        self.input = input;
                        self.core.native_read_progress(time.now);
                    } else {
                        self.core.native_lost();
                    }
                    return Poll::Ready(Ok(Activity::Io));
                }
                Poll::Ready(Err(error)) => {
                    if matches!(error, HostError::Peer(_)) {
                        self.core.native_lost();
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {}
            }
        }
        self.core.tick(time.now);
        Poll::Pending
    }
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Activity, HostError>> {
        if self.core.write_interest()
            && let Carrier::Connected(peer) = &self.carrier
        {
            match peer.poll_write_ready(cx) {
                Poll::Ready(Ok(())) => {
                    let t = match self.core.write_ready(time, entropy) {
                        Ok(Some(t)) => t,
                        Ok(None) => return Poll::Pending,
                        Err(e) => return Poll::Ready(Err(e.into())),
                    };
                    let bytes = match self.core.write_bytes(t) {
                        Ok(b) => b,
                        Err(e) => return Poll::Ready(Err(e.into())),
                    };
                    let result = match peer.try_write(bytes) {
                        Ok(0) => WriteResult::Zero,
                        Ok(n) => WriteResult::Bytes(n),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) =>
                        {
                            WriteResult::Retry
                        }
                        Err(e) => {
                            let ack = self.core.written(t, WriteResult::Fatal, time, entropy);
                            return Poll::Ready(match ack {
                                Ok(()) => Err(HostError::Peer(e)),
                                Err(e) => Err(e.into()),
                            });
                        }
                    };
                    return Poll::Ready(
                        self.core
                            .written(t, result, time, entropy)
                            .map(|()| {
                                if matches!(result, WriteResult::Retry | WriteResult::Zero) {
                                    Activity::Retry
                                } else {
                                    Activity::Io
                                }
                            })
                            .map_err(HostError::from),
                    );
                }
                Poll::Ready(Err(e)) => {
                    self.core.native_lost();
                    return Poll::Ready(Err(HostError::Peer(e)));
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }
}

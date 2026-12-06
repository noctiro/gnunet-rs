//! Actual Quinn stream4 IO. No transport-node/TCP/UDP business dependency.
use crate::{SendId, application::Step, ipc::SendBody};
use gnunet_transport_quic::{Instance, Role, frame, raw as profile};
use gnunet_types::{Error as Protocol, MonoInstant};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::Instant;

mod send;
use send::Sending;

const READ_SLICE: usize = 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FrameId<'id> {
    epoch: gnunet_transport_quic::Epoch<'id>,
    serial: u64,
}
pub(crate) struct FrameView<'a, 'id> {
    pub(crate) id: FrameId<'id>,
    pub(crate) bytes: &'a [u8],
}
type Streams = (quinn::SendStream, quinn::RecvStream);
type Opening = Pin<Box<dyn Future<Output = Result<Streams, quinn::ConnectionError>> + Send>>;

fn open_stream(connection: quinn::Connection, role: Role) -> Opening {
    Box::pin(async move {
        match role {
            Role::Initiator { .. } => connection.open_bi().await,
            Role::Acceptor => connection.accept_bi().await,
        }
    })
}
/// Actual stream IO failure. No payload, key or unauthenticated diagnostic bytes.
#[derive(Debug)]
pub(crate) enum Failure {
    Protocol(Protocol),
    Connection(quinn::ConnectionError),
    Read(quinn::ReadError),
    Write(quinn::WriteError),
}
impl From<Protocol> for Failure {
    fn from(e: Protocol) -> Self {
        Self::Protocol(e)
    }
}
/// One actual QUIC connection with its original receive slot and identity.
/// The otherwise-unused stream0 is retained without FIN/reset/STOP; C closes
/// the connection on FIN of ANY stream. Never await0 before continuing to4.
pub(crate) struct Link<'id, 'buf> {
    connection: quinn::Connection,
    profile: Option<profile::Connection<'id, 'buf>>,
    zero: Option<Streams>,
    streams: Option<Streams>,
    opening: Option<Opening>,
    role: Role,
    tx: Option<Sending>,
    closed: bool,
    frame: Option<FrameId<'id>>,
    next_frame: u64,
}
impl<'id, 'buf> Link<'id, 'buf> {
    /// Real completed handshake is required by the outer concrete endpoint
    /// owner. Its negotiated ALPN is checked before local profile admission.
    pub(crate) fn adopt(
        connection: &quinn::Connection,
        instance: &'id Instance,
        now: MonoInstant,
        loan: &mut Option<frame::Slot<'buf>>,
        options: profile::Options,
    ) -> Result<Self, Failure> {
        let data = connection.handshake_data().ok_or(Protocol::NotReady)?;
        let data = data
            .downcast::<crate::quic_tls::HandshakeData>()
            .map_err(|_| Protocol::Unsupported)?;
        let alpn = data.protocol.as_deref().ok_or(Protocol::Unsupported)?;
        let profile = profile::Connection::new_in(instance, alpn, now, loan, options)?;
        Ok(Self {
            connection: connection.clone(),
            profile: Some(profile),
            zero: None,
            streams: None,
            opening: None,
            role: options.role,
            tx: None,
            closed: false,
            frame: None,
            next_frame: 0,
        })
    }
    pub(crate) fn may_send(&self, now: MonoInstant) -> Result<bool, Failure> {
        if self.closed {
            return Err(Protocol::Closed.into());
        }
        Ok(self.streams.is_some()
            && self
                .profile
                .as_ref()
                .ok_or(Protocol::Closed)?
                .may_send(now)?)
    }
    pub(crate) fn frame(&self, now: MonoInstant) -> Result<Option<FrameView<'_, 'id>>, Failure> {
        let profile = self.profile.as_ref().ok_or(Protocol::Closed)?;
        match profile.frame(now) {
            Ok(bytes) => Ok(Some(FrameView {
                id: self.frame.ok_or(Protocol::Conflict)?,
                bytes,
            })),
            Err(Protocol::NotReady) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
    /// Actual original FC completion only. Clock-free; stale frame callbacks
    /// cannot release a later frame even on that same long-lived stream4.
    pub(crate) fn release_frame(&mut self, id: FrameId<'id>) -> Result<usize, Failure> {
        if self.frame != Some(id) {
            return Err(Protocol::Stale.into());
        }
        let profile = self.profile.as_mut().ok_or(Protocol::Closed)?;
        let bytes = if self.closed {
            0
        } else {
            profile.release_frame()?
        };
        self.frame = None;
        Ok(bytes)
    }
    pub(crate) fn queue(
        &mut self,
        id: SendId,
        bytes: SendBody,
        hard: Instant,
        now: MonoInstant,
    ) -> Result<(), Failure> {
        if !self.may_send(now)? {
            return Err(Protocol::NotReady.into());
        }
        if self.tx.is_some() {
            return Err(Protocol::Capacity.into());
        }
        if Instant::now() >= hard {
            return Err(Protocol::Deadline.into());
        }
        if bytes.len() > profile::ADVERTISED_MTU {
            return Err(Protocol::TooLarge.into());
        }
        self.tx = Some(Sending::new(id, bytes, hard));
        Ok(())
    }
    /// Whole provider acceptance retains original metadata until the concrete
    /// communicator's original Sent callback bookkeeping actually takes it.
    pub(crate) fn take_accepted(&mut self, id: SendId) -> Result<(), Failure> {
        let row = self.tx.as_ref().ok_or(Protocol::Stale)?;
        row.confirm_accepted(id)?;
        self.tx = None;
        Ok(())
    }
    fn poll_streams(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        if self.streams.is_some() {
            return Ok(false);
        }
        // Exactly two canonical ids, so this bounded loop cannot wait on0 data.
        for _ in 0..2 {
            // Quinn's open/accept futures own the readiness registration.
            let opening = self
                .opening
                .get_or_insert_with(|| open_stream(self.connection.clone(), self.role));
            let result = opening.as_mut().poll(cx);
            let pair = match result {
                Poll::Pending => return Ok(false),
                Poll::Ready(Err(e)) => return Err(Failure::Connection(e)),
                Poll::Ready(Ok(p)) => p,
            };
            self.opening = None;
            let id = u64::from(pair.0.id());
            if id == 0 && self.zero.is_none() {
                self.zero = Some(pair);
                continue;
            }
            if id == 4 && self.zero.is_some() {
                self.streams = Some(pair);
                return Ok(true);
            }
            // Close whole original connection first; then dropping this extra
            // unexpected stream cannot implicitly FIN an otherwise-live C peer.
            self.connection
                .close(quinn::VarInt::from_u32(0), b"unexpected raw stream");
            drop(pair);
            self.closed = true;
            return Err(Protocol::Malformed.into());
        }
        Ok(false)
    }
    /// Actual stream0 traffic is a protocol error; a bounded nonblocking probe
    /// never waits on it and never originates a FIN/reset/STOP on the live peer.
    fn poll_zero(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        if let Some((_, recv)) = &mut self.zero {
            let mut one = [0u8; 1];
            match recv.poll_read(cx, &mut one) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => return Err(Failure::Read(e)),
                Poll::Ready(Ok(_)) => return Err(Protocol::Malformed.into()),
            }
        }
        Ok(())
    }
    /// One fair actual connection IO step. Source/native gate is checked by the
    /// concrete owner before this call and socket wrapper before native IO.
    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, now: MonoInstant) -> Result<Step, Failure> {
        if self.closed {
            return Err(Protocol::Closed.into());
        }
        if let Some(error) = self.connection.close_reason() {
            return Err(Failure::Connection(error));
        }
        if self.poll_streams(cx)? {
            return Ok(Step::LinkReady);
        }
        self.poll_zero(cx)?;
        let Some((send, recv)) = &mut self.streams else {
            return Ok(Step::Pending);
        };
        let profile = self.profile.as_mut().ok_or(Protocol::Closed)?;
        if matches!(self.role, Role::Initiator { .. }) {
            let suffix = profile.identity_suffix(now)?;
            if !suffix.is_empty() {
                return match Pin::new(&mut *send).poll_write(cx, suffix) {
                    Poll::Pending => Ok(Step::Pending),
                    Poll::Ready(Err(e)) => Err(Failure::Write(e)),
                    Poll::Ready(Ok(0)) => Err(Protocol::Io.into()),
                    Poll::Ready(Ok(n)) => {
                        profile.identity_accepted(n)?;
                        Ok(Step::IdentityAccepted(n))
                    }
                };
            }
        }
        if let Some(tx) = &mut self.tx
            && let Some(step) = tx.poll(send, cx)?
        {
            return Ok(step);
        }
        if profile.finished() {
            // This is the post-FIN clock check. Receive reports an already
            // held frame itself, so the active path need only ask it once.
            return match profile.frame(now) {
                Ok(_) => Ok(Step::Frame),
                Err(Protocol::NotReady) => Ok(Step::Pending),
                Err(error) => Err(error.into()),
            };
        }
        let step = match profile.poll_receive(profile::STREAM_ID, now, |window| {
            let len = window.len().min(READ_SLICE);
            recv.poll_read(cx, &mut window[..len])
                .map_err(Failure::Read)
        }) {
            Poll::Pending => return Ok(Step::Pending),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Ready(Ok(None)) => return Ok(Step::Fin),
            Poll::Ready(Ok(Some(step))) => step,
        };
        if let Some(claim) = step.claim {
            return Ok(Step::Claim(claim.0));
        }
        if step.frame {
            if self.frame.is_none() {
                let serial = self.next_frame.checked_add(1).ok_or(Protocol::Overflow)?;
                self.next_frame = serial;
                self.frame = Some(FrameId {
                    epoch: profile.epoch(),
                    serial,
                });
            }
            return Ok(Step::Frame);
        }
        if step.consumed > 0 {
            Ok(Step::Activity {
                read: step.consumed,
            })
        } else {
            Ok(Step::Pending)
        }
    }
    /// Actual original connection close is requested before stream handles may
    /// drop. This is local shutdown only; driver/UDP drain still remains owned.
    pub(crate) fn close(&mut self) {
        if !self.closed {
            self.connection.close(quinn::VarInt::from_u32(0), b"");
            self.closed = true
        }
        self.opening = None;
        if let Some(tx) = &mut self.tx {
            tx.stop();
        }
        if let Some(profile) = &mut self.profile {
            profile.retire();
        }
    }
    /// Original retained send acceptance; zero differs from an exposed prefix.
    pub(crate) fn pending_send(&self) -> Option<(SendId, usize, usize)> {
        self.tx.as_ref().map(Sending::receipt)
    }
    /// Caller must first confirm actual original backend driver, incoming FC and
    /// communicator output debts retired. No new source may borrow early.
    pub(crate) fn recycle(mut self) -> Result<frame::Slot<'buf>, Failure> {
        self.close();
        drop(self.streams.take());
        drop(self.zero.take());
        self.profile
            .take()
            .map(|p| p.recycle())
            .ok_or_else(|| Protocol::Stale.into())
    }
}
impl Drop for Link<'_, '_> {
    fn drop(&mut self) {
        self.close();
    }
}

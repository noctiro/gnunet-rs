//! Receive storage and packet views shared by native TUN and the helper stream.

use crate::{Epoch, Loss, Mode, PacketError, Version, WriteId, decode};
use std::{
    cell::RefCell,
    fmt, io, mem,
    ops::Range,
    rc::Rc,
    task::{Context, Poll, Waker},
};

/// Actual read observation, parameterized by the packet's storage ownership.
#[derive(Debug)]
pub enum ReadEvent<P = Received> {
    /// One actual complete normalized packet.
    Packet(P),
    /// One consumed packet rejected by explicit framing policy.
    Rejected(PacketError),
    /// Original queued packet expired with no write exposure.
    WriteExpired(WriteId),
    /// Original packet-source retirement happened before this observation.
    Lost(Loss),
    /// This caller's finite wait ended; no source/packet success is inferred.
    WaitDeadline,
    /// Original source is already closed.
    Closed,
}

impl ReadEvent {
    pub(crate) fn into_owned_or_loss(
        self,
        on_failure: impl FnOnce() -> Loss,
    ) -> ReadEvent<OwnedPacket> {
        match self {
            Self::Packet(packet) => match packet.try_into_owned() {
                Ok(packet) => ReadEvent::Packet(packet),
                Err(_) => ReadEvent::Lost(on_failure()),
            },
            Self::Rejected(error) => ReadEvent::Rejected(error),
            Self::WriteExpired(write) => ReadEvent::WriteExpired(write),
            Self::Lost(loss) => ReadEvent::Lost(loss),
            Self::WaitDeadline => ReadEvent::WaitDeadline,
            Self::Closed => ReadEvent::Closed,
        }
    }
}

#[derive(Debug)]
struct FrameInfo {
    epoch: Epoch,
    mode: Mode,
    version: Version,
}

/// One validated packet loan from the original source's reusable receive buffer.
/// Dropping it returns read credit. It holds no descriptor, child, or native ring entry.
#[derive(Debug)]
pub struct Received {
    info: FrameInfo,
    native: Range<usize>,
    buffer: ReceiveBuffer,
}

impl Received {
    /// Original verified source, even if the packet outlives its retirement.
    #[must_use]
    pub const fn epoch(&self) -> &Epoch {
        &self.info.epoch
    }

    /// Structurally validated raw packet version; checksums remain unverified.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.info.version
    }

    /// Complete raw IP bytes without the native prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.native_bytes()[self.info.mode.prefix_len()..]
    }

    /// Exact native frame, including the native prefix, without any helper envelope.
    #[must_use]
    pub fn native_bytes(&self) -> &[u8] {
        &self.buffer.bytes()[self.native.clone()]
    }

    /// Copy the native frame into compact independent storage and release read credit.
    ///
    /// # Errors
    /// Returns an allocation error if capacity is unavailable. Either outcome releases the loan.
    pub fn try_into_owned(self) -> io::Result<OwnedPacket> {
        let frame = self.native_bytes();
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(frame.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        bytes.extend_from_slice(frame);
        Ok(OwnedPacket {
            info: self.info,
            bytes,
        })
    }
}

/// A received packet with independent storage sized to its actual native frame.
pub struct OwnedPacket {
    info: FrameInfo,
    bytes: Vec<u8>,
}

impl OwnedPacket {
    /// Original verified source.
    #[must_use]
    pub const fn epoch(&self) -> &Epoch {
        &self.info.epoch
    }

    /// Structurally validated raw packet version; checksums remain unverified.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.info.version
    }

    /// Complete raw IP bytes without the native prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[self.info.mode.prefix_len()..]
    }

    /// Exact native frame, including the native prefix, without any helper envelope.
    #[must_use]
    pub fn native_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Transfer the compact native frame allocation, preserving the original prefix.
    #[must_use]
    pub fn into_native_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for OwnedPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedPacket")
            .field("info", &self.info)
            .field("native_len", &self.bytes.len())
            .finish()
    }
}

enum State {
    Ready(Vec<u8>),
    Held(Option<Waker>),
    Retired,
}

pub(crate) struct ReceiveSlot(Rc<RefCell<State>>);

impl ReceiveSlot {
    pub(crate) fn new(extent: usize) -> io::Result<Self> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(extent)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        bytes.resize(extent, 0);
        Ok(Self(Rc::new(RefCell::new(State::Ready(bytes)))))
    }

    pub(crate) fn poll_buffer(&self, cx: &Context<'_>) -> Poll<ReceiveBuffer> {
        let mut waiter = None;
        loop {
            let mut state = self.0.borrow_mut();
            match &mut *state {
                State::Ready(bytes) => {
                    let bytes = mem::take(bytes);
                    *state = State::Held(None);
                    return Poll::Ready(ReceiveBuffer {
                        slot: Rc::clone(&self.0),
                        bytes,
                        #[cfg(all(target_os = "linux", feature = "helper-process"))]
                        clear_on_return: 0,
                    });
                }
                State::Held(current) => {
                    if current.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                        return Poll::Pending;
                    }
                    if let Some(waiter) = waiter.take() {
                        let previous = current.replace(waiter);
                        drop(state);
                        drop(previous);
                        return Poll::Pending;
                    }
                }
                State::Retired => return Poll::Pending,
            }
            // User waker clone/drop/wake callbacks must run outside the state borrow.
            drop(state);
            waiter = Some(cx.waker().clone());
        }
    }

    pub(crate) fn retire(&self) {
        match self.0.replace(State::Retired) {
            State::Ready(mut bytes) => bytes.fill(0),
            State::Held(Some(waker)) => waker.wake(),
            State::Held(None) | State::Retired => {}
        }
    }
}

impl Drop for ReceiveSlot {
    fn drop(&mut self) {
        self.retire();
    }
}

pub(crate) struct ReceiveBuffer {
    slot: Rc<RefCell<State>>,
    bytes: Vec<u8>,
    #[cfg(all(target_os = "linux", feature = "helper-process"))]
    clear_on_return: usize,
}

impl ReceiveBuffer {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    #[cfg(all(target_os = "linux", feature = "helper-process"))]
    pub(crate) fn clear_on_return(&mut self, end: usize) {
        self.clear_on_return = end;
    }

    pub(crate) fn packet(
        self,
        epoch: &Epoch,
        mode: Mode,
        native: Range<usize>,
    ) -> Result<Received, PacketError> {
        let (version, _) = decode(mode, &self.bytes[native.clone()])?;
        Ok(Received {
            info: FrameInfo {
                epoch: epoch.clone(),
                mode,
                version,
            },
            native,
            buffer: self,
        })
    }
}

impl fmt::Debug for ReceiveBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveBuffer")
            .field("extent", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl Drop for ReceiveBuffer {
    fn drop(&mut self) {
        let waker = {
            let mut state = self.slot.borrow_mut();
            match &mut *state {
                State::Held(waiter) => {
                    let waker = waiter.take();
                    #[cfg(all(target_os = "linux", feature = "helper-process"))]
                    self.bytes[..self.clear_on_return].fill(0);
                    *state = State::Ready(mem::take(&mut self.bytes));
                    waker
                }
                State::Ready(_) | State::Retired => {
                    self.bytes.fill(0);
                    None
                }
            }
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

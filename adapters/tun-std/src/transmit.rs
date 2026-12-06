//! Immutable output for one packet source, with a reusable copy and alarm.

use crate::{Epoch, Mode, PacketError, Version, WriteId, prefix, version};
use gnunet_wire::official::{FrameInput, HEADER_LEN, OwnedFrame};
#[cfg(all(target_os = "linux", feature = "helper-process"))]
use gnunet_wire::official::{MessageHeader, message_type::VPN_HELPER};
use std::{
    future::Future,
    io, mem,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const HELPER_PREFIX: usize = HEADER_LEN + Mode::LinuxPi.prefix_len();

#[derive(Clone, Copy)]
pub(crate) enum Framing {
    Native(Mode),
    #[cfg(all(target_os = "linux", feature = "helper-process"))]
    Helper,
}

impl Framing {
    const fn headroom(self) -> usize {
        match self {
            Self::Native(mode) => mode.prefix_len(),
            #[cfg(all(target_os = "linux", feature = "helper-process"))]
            Self::Helper => HELPER_PREFIX,
        }
    }

    fn encode(self, v: Version, size: usize) -> io::Result<[u8; HELPER_PREFIX]> {
        #[cfg(not(all(target_os = "linux", feature = "helper-process")))]
        let _ = size;
        let mut header = [0; HELPER_PREFIX];
        match self {
            Self::Native(mode) => {
                let native = prefix(mode, v);
                header[..native.len()].copy_from_slice(&native);
            }
            #[cfg(all(target_os = "linux", feature = "helper-process"))]
            Self::Helper => {
                MessageHeader::from_total_size(VPN_HELPER, size)
                    .map_err(|_| PacketError::TooLarge)?
                    .encode(&mut header)
                    .map_err(io::Error::other)?;
                header[HEADER_LEN..].copy_from_slice(&prefix(Mode::LinuxPi, v));
            }
        }
        Ok(header)
    }
}

pub(crate) struct Original {
    pub(crate) id: WriteId,
    pub(crate) raw_bytes: usize,
    pub(crate) until: Instant,
}

struct Pending {
    original: Original,
    body: Body,
}

enum Body {
    Copied(Zeroizing<Vec<u8>>),
    Transferred(OwnedFrame),
}

pub(crate) struct Output {
    framing: Framing,
    maximum: usize,
    next: u64,
    pending: Option<Pending>,
    // A transferred allocation is never cached here.
    spare: Zeroizing<Vec<u8>>,
    alarm: Alarm,
}

impl Output {
    pub(crate) fn new(framing: Framing, maximum: usize) -> Self {
        Self {
            framing,
            maximum,
            next: 0,
            pending: None,
            spare: Zeroizing::default(),
            alarm: Alarm::default(),
        }
    }

    pub(crate) const fn maximum(&self) -> usize {
        self.maximum
    }

    pub(crate) const fn headroom(&self) -> usize {
        self.framing.headroom()
    }

    pub(crate) fn queue(
        &mut self,
        epoch: &Epoch,
        mut raw: FrameInput<'_>,
        until: Instant,
    ) -> io::Result<WriteId> {
        if self.pending.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "original packet retained",
            ));
        }
        if Instant::now() >= until {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "packet queue deadline",
            ));
        }
        let raw_bytes = raw.bytes().len();
        if raw_bytes > self.maximum {
            return Err(PacketError::TooLarge.into());
        }
        let v = version(raw.bytes())?;
        let headroom = self.headroom();
        let size = raw_bytes
            .checked_add(headroom)
            .ok_or(PacketError::TooLarge)?;
        let next = self
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("packet write identity exhausted"))?;
        let header = self.framing.encode(v, size)?;
        let header = &header[..headroom];
        let timer = tokio::time::sleep_until(until);
        let body = if let Some(mut frame) = raw.take_buffer_with_prefix(headroom, size) {
            frame.bytes_mut()[..headroom].copy_from_slice(header);
            Body::Transferred(frame.freeze())
        } else {
            self.spare
                .try_reserve_exact(size)
                .map_err(io::Error::other)?;
            self.spare.extend_from_slice(header);
            self.spare.extend_from_slice(raw.bytes());
            Body::Copied(mem::take(&mut self.spare))
        };
        let id = WriteId {
            epoch: epoch.clone(),
            serial: next,
            #[cfg(all(target_os = "linux", feature = "helper-process"))]
            helper_prefix: 0,
        };
        self.alarm.start(timer);
        self.pending = Some(Pending {
            original: Original {
                id: id.clone(),
                raw_bytes,
                until,
            },
            body,
        });
        self.next = next;
        Ok(id)
    }

    pub(crate) fn original(&self) -> Option<&Original> {
        self.pending.as_ref().map(|p| &p.original)
    }

    pub(crate) fn pending(&self) -> Option<(&Original, &[u8])> {
        let p = self.pending.as_ref()?;
        let bytes = match &p.body {
            Body::Copied(bytes) => bytes.as_slice(),
            Body::Transferred(frame) => frame.bytes(),
        };
        Some((&p.original, bytes))
    }

    #[cfg(all(target_os = "linux", feature = "helper-process"))]
    pub(crate) fn record_helper_prefix(&mut self, accepted: usize) {
        if let Some(p) = &mut self.pending {
            p.original.id.helper_prefix = accepted;
        }
    }

    pub(crate) fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.pending.as_ref().is_some_and(|p| {
            Instant::now() >= p.original.until || self.alarm.poll(cx) == Some(Poll::Ready(()))
        })
    }

    pub(crate) fn take(&mut self) -> Option<Original> {
        let p = self.pending.take()?;
        self.alarm.disarm();
        if let Body::Copied(mut bytes) = p.body {
            bytes.as_mut_slice().zeroize();
            bytes.clear();
            self.spare = bytes;
        }
        Some(p.original)
    }

    pub(crate) fn retire(&mut self) -> Option<WriteId> {
        self.alarm = Alarm::default();
        self.spare = Zeroizing::default();
        self.pending.take().map(|p| p.original.id)
    }
}

// Drop the timer registration on settlement without freeing its pinned storage.
// A new write then binds to the runtime that queues it, with no previous waker.
#[derive(Default)]
pub(crate) struct Alarm(Option<Pin<Box<Option<Sleep>>>>);

impl Alarm {
    fn start(&mut self, timer: Sleep) {
        self.0
            .get_or_insert_with(|| Box::pin(None))
            .as_mut()
            .set(Some(timer));
    }

    fn timer(&mut self) -> Option<Pin<&mut Sleep>> {
        self.0.as_mut()?.as_mut().as_pin_mut()
    }

    #[cfg(windows)]
    pub(crate) fn reset(&mut self, until: Instant) {
        if let Some(timer) = self.timer() {
            timer.reset(until);
        } else {
            self.start(tokio::time::sleep_until(until));
        }
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>) -> Option<Poll<()>> {
        self.timer().map(|timer| timer.poll(cx))
    }

    pub(crate) fn disarm(&mut self) {
        if let Some(slot) = &mut self.0 {
            slot.as_mut().set(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Stamp;
    use std::{cell::Cell, rc::Rc, task::Waker, time::Duration};

    #[test]
    fn cancelled_alarm_cannot_expire_the_replacement_write() -> io::Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()?
            .block_on(async {
                let epoch = Epoch(Rc::new(Stamp {
                    alive: Cell::new(true),
                    route_table: None,
                }));
                let mut output = Output::new(Framing::Native(Mode::RawIp), 1280);
                let mut packet = [0; 20];
                packet[0] = 0x45;
                packet[3] = 20;
                let original_lifetime = Duration::from_secs(1);
                let first = output.queue(
                    &epoch,
                    packet.as_slice().into(),
                    Instant::now() + original_lifetime,
                )?;
                let mut cx = Context::from_waker(Waker::noop());
                assert!(!output.expired(&mut cx));
                let allocation = output.alarm.0.as_deref().map(std::ptr::from_ref);
                assert_eq!(output.take().map(|p| p.id), Some(first));
                assert!(output.alarm.timer().is_none());

                let second = output.queue(
                    &epoch,
                    packet.as_slice().into(),
                    Instant::now() + 2 * original_lifetime,
                )?;
                assert_eq!(
                    output.alarm.0.as_deref().map(std::ptr::from_ref),
                    allocation
                );
                assert!(!output.expired(&mut cx));
                tokio::time::advance(original_lifetime).await;
                assert!(!output.expired(&mut cx));
                tokio::time::advance(original_lifetime).await;
                assert!(output.expired(&mut cx));
                assert_eq!(output.take().map(|p| p.id), Some(second));
                assert!(output.alarm.timer().is_none());
                assert!(output.retire().is_none());
                assert!(output.alarm.0.is_none());
                assert_eq!(output.spare.capacity(), 0);
                Ok(())
            })
    }
}

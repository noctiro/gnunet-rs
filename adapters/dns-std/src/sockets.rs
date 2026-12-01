//! Cached physical sockets and coalesced receive readiness.

use crate::{Family, SocketId};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::{
    network::{DatagramRead, DatagramReceiveError, DatagramScratch},
    readiness::ReadySlots,
};
use gnunet_types::Error;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key(u32, Family);

impl From<SocketId> for Key {
    fn from(id: SocketId) -> Self {
        Self(id.slot(), id.family())
    }
}

pub(super) struct Cached {
    pub(super) id: SocketId,
    pub(super) local: SocketAddr,
    pub(super) socket: Arc<UdpSocket>,
    read: Waker,
}

pub(super) struct Sockets {
    rows: PackedSlots<Cached>,
    // Core slots are selected randomly and can be sparse even with one live
    // socket. Keep native locations dense and check the full cache generation.
    by_key: HashMap<Key, PackedSlot>,
    ready: ReadySlots,
}

impl Sockets {
    pub(super) fn new(request_slots: usize) -> Result<Self, Error> {
        let limit = request_slots.checked_mul(2).ok_or(Error::Capacity)?;
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_key: HashMap::new(),
            ready: ReadySlots::new(limit)?,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    fn find(&self, key: Key) -> Option<(PackedSlot, &Cached)> {
        let slot = *self.by_key.get(&key)?;
        Some((slot, self.rows.get(slot)?))
    }

    pub(super) fn at(&self, slot: usize, family: Family) -> Option<&Cached> {
        self.find(Key(u32::try_from(slot).ok()?, family))
            .map(|(_, socket)| socket)
    }

    pub(super) fn get(&self, id: SocketId) -> Option<&Cached> {
        let (_, socket) = self.find(id.into())?;
        (socket.id == id).then_some(socket)
    }

    pub(super) fn open(
        &mut self,
        id: SocketId,
        bind: impl FnOnce() -> io::Result<(SocketAddr, UdpSocket)>,
    ) -> io::Result<SocketAddr> {
        let key = id.into();
        if self.by_key.contains_key(&key) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let entry = self.rows.reserve_entry().map_err(io::Error::other)?;
        let offset = entry.slot().offset();
        self.by_key.try_reserve(1).map_err(io::Error::other)?;
        self.ready.reserve(offset).map_err(io::Error::other)?;
        let (local, socket) = bind()?;
        let read = self
            .ready
            .install_parked(offset)
            .map_err(io::Error::other)?;
        let installed = entry.insert(Cached {
            id,
            local,
            socket: Arc::new(socket),
            read,
        });
        let previous = self.by_key.insert(key, installed);
        debug_assert!(previous.is_none());
        Ok(local)
    }

    pub(super) fn arm(&self, id: SocketId) -> Result<(), Error> {
        let (slot, cached) = self.find(id.into()).ok_or(Error::StaleGeneration)?;
        if cached.id != id {
            return Err(Error::StaleGeneration);
        }
        self.ready.schedule(slot.offset());
        Ok(())
    }

    pub(super) fn retire(&mut self, id: SocketId, keep_socket: bool) {
        let Some((slot, cached)) = self.find(id.into()) else {
            return;
        };
        if cached.id != id {
            return;
        }
        self.ready.remove(slot.offset());
        if !keep_socket {
            let previous = self.by_key.remove(&id.into());
            debug_assert_eq!(previous, Some(slot));
            drop(self.rows.remove(slot));
            if self.rows.is_empty() {
                self.by_key = HashMap::new();
            } else {
                self.rows.reclaim_sparse_capacity();
                let len = self.rows.len();
                if len <= self.by_key.capacity() / 4 {
                    self.by_key.shrink_to(len * 2);
                }
            }
        }
    }

    pub(super) fn clear(&mut self) {
        self.ready.clear();
        self.rows.clear();
        self.by_key = HashMap::new();
    }

    pub(super) fn poll<'a>(
        &self,
        cx: &mut Context<'_>,
        scratch: &'a DatagramScratch,
        interested: impl Fn(SocketId) -> bool,
    ) -> Poll<(SocketId, Result<DatagramRead<'a>, DatagramReceiveError>)> {
        if self.rows.is_empty() {
            return Poll::Pending;
        }
        self.ready.begin(cx.waker());
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let Some(cached) = self.rows.get(slot).filter(|cached| interested(cached.id)) else {
                continue;
            };
            if let Poll::Ready(result) =
                scratch.poll_recv_from(&cached.socket, &mut Context::from_waker(&cached.read))
            {
                // A positive receive may leave another packet queued, and an
                // allocation failure leaves the current packet unread.
                self.ready.schedule(slot.offset());
                return Poll::Ready((cached.id, result));
            }
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

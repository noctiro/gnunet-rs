//! Original default sockets and on-demand storage for promoted scan sockets.

use gnunet_resources::{PackedEntry, PackedSlot, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::Error;
use std::task::{Context, Poll, Waker};

use crate::socket::{DatagramSocket, Receipt, SocketError};

struct Scan {
    socket: DatagramSocket,
    read: Waker,
}

pub(super) struct Scans {
    rows: PackedSlots<Scan>,
    ready: ReadySlots,
}

pub(super) struct ScanEntry<'a> {
    entry: PackedEntry<'a, Scan>,
    ready: &'a ReadySlots,
    index: usize,
}

impl ScanEntry<'_> {
    pub(super) const fn index(&self) -> usize {
        self.index
    }

    pub(super) fn install(self, socket: DatagramSocket) -> Result<(), Error> {
        let read = self.ready.install(self.entry.slot().offset())?;
        let _slot = self.entry.insert(Scan { socket, read });
        Ok(())
    }
}

impl Scans {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
        })
    }

    fn receive(&mut self) -> Option<(PackedSlot, Result<Receipt, SocketError>)> {
        while let Some(offset) = self.ready.pop() {
            let Some(slot) = PackedSlot::from_offset(offset) else {
                continue;
            };
            let Some(scan) = self.rows.get_mut(slot) else {
                continue;
            };
            if let Poll::Ready(result) = scan
                .socket
                .poll_receive(&mut Context::from_waker(&scan.read))
            {
                // The kernel may have another packet, or this receipt may
                // stay held for ACK/effect room. Do not wake the parent for
                // this retry: that local pressure is released by other steps.
                self.ready.schedule(offset);
                return Some((slot, result));
            }
        }
        None
    }
}

pub(super) struct Sockets {
    defaults: Vec<DatagramSocket>,
    scans: Option<Scans>,
    next_default: usize,
    scans_first: bool,
}

pub(super) struct ReceiveRound {
    default: usize,
    defaults_left: usize,
    scans_ready: bool,
    scans_first: bool,
}

impl Sockets {
    pub(super) const fn new(defaults: Vec<DatagramSocket>) -> Self {
        Self {
            defaults,
            scans: None,
            next_default: 0,
            scans_first: false,
        }
    }

    pub(super) fn defaults(&self) -> &[DatagramSocket] {
        &self.defaults
    }

    pub(super) fn defaults_mut(&mut self) -> &mut [DatagramSocket] {
        &mut self.defaults
    }

    pub(super) fn enable_scans(&mut self, scans: Scans) {
        self.scans = Some(scans);
    }

    fn scan_slot(&self, index: usize) -> Option<PackedSlot> {
        PackedSlot::from_offset(index.checked_sub(self.defaults.len())?)
    }

    pub(super) fn get(&self, index: usize) -> Option<&DatagramSocket> {
        if index < self.defaults.len() {
            return self.defaults.get(index);
        }
        let slot = self.scan_slot(index)?;
        self.scans.as_ref()?.rows.get(slot).map(|scan| &scan.socket)
    }

    pub(super) fn get_mut(&mut self, index: usize) -> Option<&mut DatagramSocket> {
        if index < self.defaults.len() {
            return self.defaults.get_mut(index);
        }
        let slot = self.scan_slot(index)?;
        self.scans
            .as_mut()?
            .rows
            .get_mut(slot)
            .map(|scan| &mut scan.socket)
    }

    pub(super) fn reserve_scan(&mut self) -> Result<ScanEntry<'_>, Error> {
        let scans = self.scans.as_mut().ok_or(Error::NotReady)?;
        let entry = scans.rows.reserve_entry_with_floor(1)?;
        let offset = entry.slot().offset();
        scans.ready.reserve(offset)?;
        Ok(ScanEntry {
            entry,
            ready: &scans.ready,
            index: self.defaults.len() + offset,
        })
    }

    pub(super) fn remove_scan(&mut self, index: usize) {
        if let Some(slot) = self.scan_slot(index)
            && let Some(scans) = &mut self.scans
        {
            scans.ready.remove(slot.offset());
            if let Some(scan) = scans.rows.remove(slot) {
                drop(scan);
                scans.rows.reclaim_sparse_capacity_above(1);
            }
        }
    }

    pub(super) fn clear_scans(&mut self) {
        if let Some(scans) = &mut self.scans {
            scans.ready.clear();
            scans.rows.clear();
        }
    }

    pub(super) fn close(&mut self) {
        self.clear_scans();
        for socket in &mut self.defaults {
            socket.close();
        }
    }

    pub(super) fn is_quiescent(&self) -> bool {
        self.defaults.iter().all(DatagramSocket::is_quiescent)
            && self
                .scans
                .as_ref()
                .is_none_or(|scans| scans.rows.values().all(|scan| scan.socket.is_quiescent()))
    }

    pub(super) fn receive_round(&self, cx: &Context<'_>) -> ReceiveRound {
        let scans_ready = self
            .scans
            .as_ref()
            .is_some_and(|scans| !scans.rows.is_empty() && scans.ready.begin(cx.waker()));
        ReceiveRound {
            default: self.next_default,
            defaults_left: self.defaults.len(),
            scans_ready,
            scans_first: self.scans_first,
        }
    }

    pub(super) fn receive_next(
        &mut self,
        cx: &mut Context<'_>,
        round: &mut ReceiveRound,
    ) -> Option<(usize, Result<Receipt, SocketError>)> {
        loop {
            if round.scans_ready && (round.scans_first || round.defaults_left == 0) {
                if let Some((slot, result)) = self.scans.as_mut().and_then(Scans::receive) {
                    return Some((self.defaults.len() + slot.offset(), result));
                }
                round.scans_ready = false;
            }
            if round.defaults_left == 0 {
                return None;
            }
            let index = round.default;
            round.default = (index + 1) % self.defaults.len();
            round.defaults_left -= 1;
            if let Poll::Ready(result) = self.defaults[index].poll_receive(cx) {
                return Some((index, result));
            }
        }
    }

    pub(super) fn received(&mut self, index: usize) {
        self.scans_first = index < self.defaults.len();
        if self.scans_first {
            self.next_default = (index + 1) % self.defaults.len();
        }
    }
}

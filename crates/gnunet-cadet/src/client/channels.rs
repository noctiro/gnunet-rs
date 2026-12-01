//! Stable channel rows with an intrusive radix index over wire numbers.

use core::{
    mem,
    num::{NonZeroU32, NonZeroU64},
};
use gnunet_types::Error;

type Row = NonZeroU32;
type Link = Option<Row>;

fn index(row: Row) -> usize {
    row.get() as usize - 1
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Creating,
    Open,
    Closing,
}

#[derive(Clone, Copy)]
pub(super) struct Record {
    wire: u32,
    children: [Link; 2],
    pub(super) serial: u64,
    pub(super) peer: [u8; 32],
    pub(super) port: [u8; 64],
    pub(super) options: u32,
    pub(super) credit: u32,
    pub(super) receive: Option<NonZeroU64>,
    pub(super) phase: Phase,
}

#[derive(Clone, Copy)]
enum Slot {
    Empty(Link),
    Live(Record),
}

/// Caller-owned bounded channel metadata. Payload bytes remain with the host's
/// original received frame, never an implicit heap queue in this owner.
#[derive(Clone, Copy)]
pub struct ChannelSlot(Slot);

impl ChannelSlot {
    /// Empty fixed storage without allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self(Slot::Empty(None))
    }
}

impl Default for ChannelSlot {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
enum Edge {
    Root,
    Child { parent: Row, side: usize },
}

pub(super) struct Vacancy<'table, 'slots> {
    table: &'table mut Channels<'slots>,
    wire: u32,
    edge: Edge,
}

impl Vacancy<'_, '_> {
    pub(super) fn require_capacity(&self) -> Result<(), Error> {
        self.table.require_capacity()
    }

    pub(super) fn install(
        self,
        serial: u64,
        peer: [u8; 32],
        port: [u8; 64],
        options: u32,
        phase: Phase,
    ) -> Result<usize, Error> {
        self.table.insert(
            self.edge,
            Record {
                wire: self.wire,
                children: [None; 2],
                serial,
                peer,
                port,
                options,
                credit: 0,
                receive: None,
                phase,
            },
        )
    }
}

pub(super) struct Channels<'slots> {
    slots: &'slots mut [ChannelSlot],
    root: Link,
    recycled: Link,
    issued: u32,
    live: u32,
}

impl<'slots> Channels<'slots> {
    pub(super) fn new(slots: &'slots mut [ChannelSlot]) -> Result<Self, Error> {
        if slots.is_empty() {
            return Err(Error::InvalidInput);
        }
        u32::try_from(slots.len()).map_err(|_| Error::Capacity)?;
        if slots.iter().any(|slot| matches!(slot.0, Slot::Live(_))) {
            return Err(Error::Conflict);
        }
        Ok(Self {
            slots,
            root: None,
            recycled: None,
            issued: 0,
            live: 0,
        })
    }

    pub(super) fn get(&self, slot: usize, wire: u32) -> Option<&Record> {
        match &self.slots.get(slot)?.0 {
            Slot::Live(record) if record.wire == wire => Some(record),
            _ => None,
        }
    }

    pub(super) fn get_mut(&mut self, slot: usize, wire: u32) -> Option<&mut Record> {
        match &mut self.slots.get_mut(slot)?.0 {
            Slot::Live(record) if record.wire == wire => Some(record),
            _ => None,
        }
    }

    pub(super) fn find(&self, wire: u32) -> Result<Option<usize>, Error> {
        let (_, row) = self.locate(wire)?;
        Ok(row.map(index))
    }

    pub(super) fn find_mut(&mut self, wire: u32) -> Result<Option<(usize, &mut Record)>, Error> {
        let (_, Some(row)) = self.locate(wire)? else {
            return Ok(None);
        };
        Ok(Some((index(row), self.node_mut(row)?)))
    }

    pub(super) fn vacant(&mut self, wire: u32) -> Result<Vacancy<'_, 'slots>, Error> {
        let (edge, row) = self.locate(wire)?;
        if row.is_some() {
            return Err(Error::Conflict);
        }
        Ok(Vacancy {
            table: self,
            wire,
            edge,
        })
    }

    pub(super) fn require_capacity(&self) -> Result<(), Error> {
        if self.live as usize == self.slots.len() {
            Err(Error::Capacity)
        } else {
            Ok(())
        }
    }

    fn insert(&mut self, edge: Edge, record: Record) -> Result<usize, Error> {
        let row = if let Some(row) = self.recycled {
            let Slot::Empty(next) = self.slots[index(row)].0 else {
                return Err(Error::Conflict);
            };
            self.recycled = next;
            row
        } else {
            self.require_capacity()?;
            let issued = self.issued.checked_add(1).ok_or(Error::Capacity)?;
            let row = Row::new(issued).ok_or(Error::Capacity)?;
            self.issued = issued;
            row
        };
        let slot = index(row);
        self.slots[slot].0 = Slot::Live(record);
        self.point(edge, Some(row))?;
        self.live += 1;
        Ok(slot)
    }

    pub(super) fn remove(&mut self, wire: u32) -> Result<Option<(usize, u64)>, Error> {
        let (edge, Some(row)) = self.locate(wire)? else {
            return Ok(None);
        };
        let mut cursor = row;
        let mut incoming = edge;
        // Replace the removed node with a leaf from its own subtree. Its key
        // has the required prefix, and no original record changes slots.
        while let Some((side, child)) = first_child(self.node(cursor)?.children) {
            incoming = Edge::Child {
                parent: cursor,
                side,
            };
            cursor = child;
        }
        if cursor == row {
            self.point(edge, None)?;
        } else {
            self.point(incoming, None)?;
            self.node_mut(cursor)?.children = self.node(row)?.children;
            self.point(edge, Some(cursor))?;
        }
        let slot = index(row);
        let serial = self.node(row)?.serial;
        self.slots[slot].0 = Slot::Empty(self.recycled);
        self.recycled = Some(row);
        self.live -= 1;
        Ok(Some((slot, serial)))
    }

    pub(super) fn clear(&mut self) -> usize {
        for slot in &mut self.slots[..self.issued as usize] {
            if matches!(slot.0, Slot::Live(_)) {
                slot.0 = Slot::Empty(None);
            }
        }
        self.root = None;
        self.recycled = None;
        self.issued = 0;
        mem::take(&mut self.live) as usize
    }

    fn locate(&self, wire: u32) -> Result<(Edge, Link), Error> {
        let mut edge = Edge::Root;
        let mut path = wire;
        let mut current = self.root;
        // Read low bits first to spread consecutive outbound numbers at the
        // top of the index. Every edge consumes one bit of the target key.
        while let Some(row) = current {
            let node = self.node(row)?;
            if node.wire == wire {
                return Ok((edge, Some(row)));
            }
            let side = (path & 1) as usize;
            current = node.children[side];
            edge = Edge::Child { parent: row, side };
            path >>= 1;
        }
        Ok((edge, None))
    }

    fn node(&self, row: Row) -> Result<&Record, Error> {
        let Slot::Live(node) = &self.slots[index(row)].0 else {
            return Err(Error::Conflict);
        };
        Ok(node)
    }

    fn node_mut(&mut self, row: Row) -> Result<&mut Record, Error> {
        let Slot::Live(node) = &mut self.slots[index(row)].0 else {
            return Err(Error::Conflict);
        };
        Ok(node)
    }

    fn point(&mut self, edge: Edge, row: Link) -> Result<(), Error> {
        match edge {
            Edge::Root => self.root = row,
            Edge::Child { parent, side } => self.node_mut(parent)?.children[side] = row,
        }
        Ok(())
    }
}

fn first_child(children: [Link; 2]) -> Option<(usize, Row)> {
    children[0]
        .map(|row| (0, row))
        .or_else(|| children[1].map(|row| (1, row)))
}

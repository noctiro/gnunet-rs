//! Fixed-capacity packets, local immutable leases, finite owners and resource accounting.
//!
//! Each internal module owns one resource mechanism. Public types are exposed here so
//! callers compose packets, slots, deadlines and physical budgets without module coupling.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "alloc")]
mod allocation;
mod bandwidth;
mod budget;
mod lease;
#[cfg(feature = "alloc")]
mod packed;
mod packet;
mod queue;
mod slot;
mod timer;

#[cfg(feature = "alloc")]
pub use allocation::{
    reclaim_sparse, reclaim_sparse_above, reclaim_sparse_deque, try_reserve_bounded,
    try_reserve_bounded_deque, try_reserve_bounded_heap, validate_array_capacity,
};
pub use bandwidth::BandwidthTracker;
pub use budget::{
    BudgetOwner, Partition, PartitionBudget, PartitionCost, PartitionUsage, Reservation,
};
pub use lease::{FrameLease, LeaseSource};
#[cfg(feature = "alloc")]
pub use packed::{
    PackedEntry, PackedRound, PackedSlot, PackedSlotHeap, PackedSlotSet, PackedSlots, QueuedEntry,
    QueuedSlots, SlotFifo, SlotLinks, SlotRows,
};
pub use packet::{FixedResources, Frame, FrameMut, FrameView, PacketChain, ResourceSet, SealPlan};
#[cfg(feature = "alloc")]
pub use packet::{HostPacket, HostResources};
pub use queue::BoundedQueue;
pub use slot::{SlotCheckpoint, SlotTable};
pub use timer::TimerWheel;

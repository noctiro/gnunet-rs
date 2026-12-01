//! Live native requests indexed by the core's stable slots.

use crate::{
    core::{Engine, Request, Source},
    packet_source::{InputRefusal, OriginalInput, ReplyPermit},
};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_types::{
    Error as Fault,
    slot_heap::{Cell, Heap},
};
use tokio::time::Instant;

enum ReturnPath<'id> {
    Available(ReplyPermit<'id>),
    Taken(Request<'id>),
}

pub(super) struct Span<'id> {
    reply: ReturnPath<'id>,
    hard: Instant,
    #[cfg(target_os = "linux")]
    pub(super) ingress: Option<gnunet_native::transparent_dns::exclusion::IngressObservation>,
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub(super) flow: Option<gnunet_native::dns_proxy::FlowId>,
}

impl<'id> Span<'id> {
    fn new(permit: ReplyPermit<'id>, hard: Instant) -> Self {
        Self {
            hard,
            #[cfg(target_os = "linux")]
            ingress: permit.ingress().cloned(),
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            flow: permit.flow_id(),
            reply: ReturnPath::Available(permit),
        }
    }

    pub(super) const fn request(&self) -> Request<'id> {
        match &self.reply {
            ReturnPath::Available(permit) => permit.request(),
            ReturnPath::Taken(request) => *request,
        }
    }

    pub(super) const fn hard(&self) -> Instant {
        self.hard
    }

    pub(super) const fn permit(&self) -> Option<&ReplyPermit<'id>> {
        match &self.reply {
            ReturnPath::Available(permit) => Some(permit),
            ReturnPath::Taken(_) => None,
        }
    }

    pub(super) fn take_permit(&mut self) -> Option<ReplyPermit<'id>> {
        let request = self.permit()?.request();
        match std::mem::replace(&mut self.reply, ReturnPath::Taken(request)) {
            ReturnPath::Available(permit) => Some(permit),
            ReturnPath::Taken(_) => None,
        }
    }

    pub(super) fn restore_permit(&mut self, permit: ReplyPermit<'id>) -> Result<(), Fault> {
        let ReturnPath::Taken(request) = self.reply else {
            return Err(Fault::Conflict);
        };
        if request != permit.request() {
            return Err(Fault::StaleGeneration);
        }
        self.reply = ReturnPath::Available(permit);
        Ok(())
    }
}

#[derive(Default)]
struct Location {
    // One-based dense row position, or zero if the slot has no native owner.
    position: u32,
    deadline: Cell,
}

impl Location {
    fn row(&self) -> Option<usize> {
        self.position.checked_sub(1).map(|row| row as usize)
    }
}

pub(super) struct Requests<'id> {
    slots: Vec<Location>,
    spans: Vec<Span<'id>>,
    deadlines: Heap,
    limit: usize,
}

impl<'id> Requests<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        u32::try_from(limit).map_err(|_| Fault::Capacity)?;
        validate_array_capacity::<Span<'id>>(limit)?;
        validate_array_capacity::<Location>(limit)?;
        Ok(Self {
            slots: Vec::new(),
            spans: Vec::new(),
            deadlines: Heap::default(),
            limit,
        })
    }

    pub(super) fn is_full(&self) -> bool {
        self.spans.len() == self.limit
    }

    pub(super) fn admit(
        &mut self,
        engine: &mut Engine<'id>,
        source: Source<'id>,
        input: OriginalInput,
        now: u64,
        until: u64,
        hard: Instant,
    ) -> Result<Request<'id>, InputRefusal> {
        let permit = input.admit(engine, source, now, until, |index| {
            if self.slots.get(index).and_then(Location::row).is_some() {
                return Err(Fault::Conflict);
            }
            try_reserve_bounded(&mut self.spans, self.limit, 1)?;
            let additional = (index + 1).saturating_sub(self.slots.len());
            try_reserve_bounded(&mut self.slots, self.limit, additional)
        })?;
        let request = permit.request();
        let index = request.slot_index();
        if index >= self.slots.len() {
            self.slots.resize_with(index + 1, Location::default);
        }
        self.spans.push(Span::new(permit, hard));
        self.slots[index].position = self.spans.len() as u32;
        self.update_deadline(index, true);
        Ok(request)
    }

    fn row(&self, request: Request<'id>) -> Option<usize> {
        let row = self.slots.get(request.slot_index())?.row()?;
        (self.spans.get(row)?.request() == request).then_some(row)
    }

    pub(super) fn get_mut(&mut self, request: Request<'id>) -> Option<&mut Span<'id>> {
        let row = self.row(request)?;
        self.spans.get_mut(row)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Span<'id>> {
        self.spans.iter()
    }

    #[cfg(any(windows, target_os = "linux"))]
    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut Span<'id>> {
        self.spans.iter_mut()
    }

    fn first_deadline(&self) -> Option<usize> {
        self.deadlines.first(&self.slots, |slot| &slot.deadline)
    }

    fn span_at(&self, index: usize) -> Option<&Span<'id>> {
        self.spans.get(self.slots.get(index)?.row()?)
    }

    pub(super) fn next_hard(&self) -> Option<Instant> {
        Some(self.span_at(self.first_deadline()?)?.hard)
    }

    fn update_deadline(&mut self, index: usize, armed: bool) {
        let spans = &self.spans;
        self.deadlines.update(
            &mut self.slots,
            index,
            |slot| &mut slot.deadline,
            |slot, i| {
                if i == index && !armed {
                    return None;
                }
                Some(spans.get(slot.row()?)?.hard)
            },
        );
    }

    pub(super) fn expire(&mut self, engine: &mut Engine<'id>, now: Instant) -> Result<(), Fault> {
        while let Some(index) = self.first_deadline() {
            let span = self.span_at(index).ok_or(Fault::Conflict)?;
            if now < span.hard {
                break;
            }
            engine.abort(span.request())?;
            // The original row remains until its native I/O has settled.
            self.update_deadline(index, false);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, request: Request<'id>) {
        let Some(row) = self.row(request) else {
            return;
        };
        let index = request.slot_index();
        if self.slots[index].deadline.is_indexed() {
            self.update_deadline(index, false);
        }
        self.slots[index].position = 0;
        let _retired = self.spans.swap_remove(row);
        if let Some(moved) = self.spans.get(row) {
            self.slots[moved.request().slot_index()].position = row as u32 + 1;
        }

        let capacity = self.spans.capacity();
        reclaim_sparse(&mut self.spans);
        if self.spans.is_empty() {
            self.slots.clear();
        } else if self.spans.capacity() < capacity {
            // Compute the live extent only when the dense table compacts.
            let extent = self
                .spans
                .iter()
                .map(|span| span.request().slot_index() + 1)
                .max()
                .unwrap_or(0);
            self.slots.truncate(extent);
        }
        reclaim_sparse(&mut self.slots);
    }

    pub(super) fn clear(&mut self) {
        self.slots = Vec::new();
        self.spans = Vec::new();
        self.deadlines = Heap::default();
    }
}

#[cfg(test)]
pub(super) mod tests;

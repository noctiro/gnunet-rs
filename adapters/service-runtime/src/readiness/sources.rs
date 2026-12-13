//! Ready sources with first-frame, input and output deadlines.

use super::ReadySources;
use gnunet_resources::{PackedSlot, PackedSlotHeap};
use gnunet_types::Error;
use std::{task::Waker, time::Duration};
use tokio::time::Instant;

#[derive(Default)]
struct Deadlines {
    first: Option<Instant>,
    input: Option<Instant>,
    output: Option<Instant>,
}

impl Deadlines {
    fn next(&self) -> Option<Instant> {
        [self.first, self.input, self.output]
            .into_iter()
            .flatten()
            .min()
    }
}

/// Access to the oldest outstanding output's lifetime during a source edit.
pub struct OutputDeadline<'a>(&'a mut Option<Instant>);

impl OutputDeadline<'_> {
    /// Start the lifetime if no earlier output is still outstanding.
    ///
    /// # Errors
    /// Returns an overflow error if the lifetime exceeds the native clock range.
    pub fn arm(self, lifetime: Duration) -> Result<(), Error> {
        if self.0.is_none() {
            *self.0 = Some(
                Instant::now()
                    .checked_add(lifetime)
                    .ok_or(Error::Overflow)?,
            );
        }
        Ok(())
    }

    /// Disarm the deadline after all original output has drained.
    pub fn settle(self) {
        *self.0 = None;
    }
}

struct Entry<T> {
    value: T,
    deadlines: Deadlines,
}

impl<T> Entry<T> {
    fn deadline(&self) -> Option<Instant> {
        self.deadlines.next()
    }
}

/// Packed ownership of native framed sources. Readiness and native deadlines
/// are indexed by slot and invalidated before that slot can be reused. A slot
/// locates its current occupant; service tokens still have to prove identity.
pub struct FramedSources<T> {
    sources: ReadySources<Entry<T>>,
    deadlines: PackedSlotHeap,
}

impl<T> FramedSources<T> {
    /// Set the source limit without allocating source rows or starting a timer.
    ///
    /// # Errors
    /// Refuses limits outside the supported packed slot or row layout range.
    pub fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            sources: ReadySources::new(limit)?,
            deadlines: PackedSlotHeap::default(),
        })
    }

    /// Admit one source and make it eligible for its first readiness poll.
    ///
    /// # Errors
    /// Preserves a reservation or constructor failure without admitting a source.
    pub fn insert(
        &mut self,
        first: Instant,
        build: impl FnOnce(PackedSlot) -> Result<T, Error>,
    ) -> Result<PackedSlot, Error> {
        let limit = self.sources.rows().limit();
        let slot = self.sources.insert(|slot| {
            self.deadlines.reserve(slot, limit)?;
            Ok(Entry {
                value: build(slot)?,
                deadlines: Deadlines {
                    first: Some(first),
                    ..Deadlines::default()
                },
            })
        })?;
        self.deadlines
            .update(self.sources.rows(), slot, Entry::deadline);
        Ok(slot)
    }

    /// Retire the source registration and return its value to the owner.
    pub fn remove(&mut self, slot: PackedSlot) -> Option<T> {
        let entry = self.sources.remove(slot)?;
        self.deadlines
            .remove(self.sources.rows(), slot, Entry::deadline);
        Some(entry.value)
    }

    /// Whether there are no occupied slots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sources.rows().is_empty()
    }

    /// Whether the source limit prevents admission.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.sources.rows().is_full()
    }

    /// Upper bound of the occupied slot range, for source-owned side indexes.
    #[must_use]
    pub fn extent(&self) -> usize {
        self.sources.rows().extent()
    }

    /// Slot of the last packed row, if any.
    #[must_use]
    pub fn last_slot(&self) -> Option<PackedSlot> {
        self.sources.rows().last_slot()
    }

    /// Borrow the current source at a slot.
    pub fn get(&self, slot: PackedSlot) -> Option<&T> {
        Some(&self.sources.rows().get(slot)?.value)
    }

    /// Borrow the current source without exposing its indexed deadlines.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        Some(&mut self.sources.get_mut(slot)?.value)
    }

    /// Borrow a row and its slot at a packed position. Removal may move the tail.
    pub fn at(&self, position: usize) -> Option<(PackedSlot, &T)> {
        let (slot, entry) = self.sources.rows().at(position)?;
        Some((slot, &entry.value))
    }

    /// Iterate live sources in packed row order.
    pub fn iter(&self) -> impl Iterator<Item = (PackedSlot, &T)> {
        self.sources
            .rows()
            .iter()
            .map(|(slot, entry)| (slot, &entry.value))
    }

    /// Register the owner and begin a bounded turn over queued ready slots.
    pub fn begin(&self, owner: &Waker) -> bool {
        self.sources.begin(owner)
    }

    /// Take one eligible slot and its current, source-specific waker.
    pub fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        self.sources.next_ready()
    }

    /// Whether another source turn has been queued.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.sources.has_ready()
    }

    /// Queue a current source after local progress or a change in its interest.
    pub fn schedule(&self, slot: PackedSlot) {
        self.sources.schedule(slot);
    }

    /// Queue all live sources for a service-wide transition such as shutdown.
    pub fn schedule_all(&self) {
        self.sources.schedule_all();
    }

    /// Read the earliest armed native deadline without scanning sources.
    #[must_use]
    pub fn first_deadline(&self) -> Option<(Instant, PackedSlot)> {
        self.deadlines.first(self.sources.rows(), Entry::deadline)
    }

    /// Whether any of this source's original deadlines has elapsed.
    #[must_use]
    pub fn expired(&self, slot: PackedSlot) -> bool {
        self.sources
            .rows()
            .get(slot)
            .and_then(Entry::deadline)
            .is_some_and(|due| Instant::now() >= due)
    }

    fn change<Output>(
        &mut self,
        slot: PackedSlot,
        update: impl FnOnce(&mut T, &mut Deadlines) -> Output,
    ) -> Option<Output> {
        let entry = self.sources.get_mut(slot)?;
        let previous = entry.deadline();
        let result = update(&mut entry.value, &mut entry.deadlines);
        if entry.deadline() != previous {
            self.deadlines
                .update(self.sources.rows(), slot, Entry::deadline);
        }
        Some(result)
    }

    /// Record positive input progress. The first byte starts the frame lifetime;
    /// the first complete frame disarms the separate admission deadline.
    ///
    /// # Errors
    /// Refuses a retired slot or a lifetime outside native clock range.
    pub fn received(
        &mut self,
        slot: PackedSlot,
        complete: bool,
        lifetime: Duration,
    ) -> Result<(), Error> {
        self.change(slot, |_, times| {
            if times.input.is_none() {
                times.input = Some(
                    Instant::now()
                        .checked_add(lifetime)
                        .ok_or(Error::Overflow)?,
                );
            }
            if complete {
                times.first = None;
            }
            Ok(())
        })
        .ok_or(Error::Stale)?
    }

    /// Disarm the input deadline after releasing the retained frame.
    ///
    /// # Errors
    /// Refuses a retired slot.
    pub fn settled_input(&mut self, slot: PackedSlot) -> Result<(), Error> {
        self.change(slot, |_, times| times.input = None)
            .ok_or(Error::Stale)
    }

    /// Edit a source and its oldest output lifetime together. The deadline index
    /// follows the edit even if the operation returns an error. A retired slot
    /// returns `None` without calling the editor.
    pub fn edit_output<Output>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut T, OutputDeadline<'_>) -> Output,
    ) -> Option<Output> {
        self.change(slot, |value, times| {
            edit(value, OutputDeadline(&mut times.output))
        })
    }

    /// Arm the oldest output deadline, keeping its original target while output
    /// remains queued.
    ///
    /// # Errors
    /// Refuses a retired slot or a lifetime outside native clock range.
    pub fn arm_output(&mut self, slot: PackedSlot, lifetime: Duration) -> Result<(), Error> {
        self.edit_output(slot, |_, deadline| deadline.arm(lifetime))
            .ok_or(Error::Stale)?
    }

    /// Disarm the output deadline after draining all original output.
    ///
    /// # Errors
    /// Refuses a retired slot.
    pub fn settled_output(&mut self, slot: PackedSlot) -> Result<(), Error> {
        self.edit_output(slot, |_, deadline| deadline.settle())
            .ok_or(Error::Stale)
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Error, FramedSources, Instant};

    #[tokio::test(start_paused = true)]
    async fn output_edits_preserve_the_oldest_deadline_and_retire_with_the_source()
    -> Result<(), Error> {
        let mut sources = FramedSources::new(1)?;
        let now = Instant::now();
        let lifetime = Duration::from_secs(5);
        let first = now + lifetime * 3;
        let slot = sources.insert(first, |_| Ok(0))?;
        let refused = sources.edit_output(slot, |queued, deadline| {
            deadline.arm(lifetime)?;
            *queued += 1;
            Err::<(), _>(Error::WouldBlock)
        });
        assert_eq!(refused, Some(Err(Error::WouldBlock)));
        assert_eq!(sources.first_deadline(), Some((now + lifetime, slot)));
        sources.received(slot, true, lifetime * 2)?;
        tokio::time::advance(lifetime).await;
        sources.arm_output(slot, lifetime * 3)?;
        assert!(sources.expired(slot));
        sources.settled_output(slot)?;
        assert_eq!(sources.first_deadline(), Some((now + lifetime * 2, slot)));
        sources.settled_input(slot)?;
        assert_eq!(sources.first_deadline(), None);
        assert_eq!(sources.remove(slot), Some(1));
        assert_eq!(
            sources.edit_output(slot, |_, deadline| deadline.settle()),
            None
        );
        let reused = sources.insert(first, |_| Ok(0))?;
        assert_eq!(reused, slot);
        assert_eq!(sources.first_deadline(), Some((first, reused)));
        Ok(())
    }
}

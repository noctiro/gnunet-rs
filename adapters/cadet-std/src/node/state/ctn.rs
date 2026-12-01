//! Original tunnel channel numbers and the work that keeps each number in use.

use super::Deadlines;
use gnunet_cadet::tunnel::context;
use gnunet_types::{Error, MonoInstant};
use std::{
    collections::{HashMap, hash_map::Entry},
    time::Duration,
};
use tokio::time::Instant;

/// Official closed-port lifetime, measured from the first authenticated OPEN.
const CLOSED_PORT_MICROS: u64 = 30_000_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct Number {
    pub(super) tunnel: usize,
    pub(super) allocation: u64,
    pub(super) wire: u32,
}

impl Number {
    pub(super) const fn new(tunnel: usize, scope: context::Scope<'_>, wire: u32) -> Self {
        Self {
            tunnel,
            allocation: scope.allocation(),
            wire,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Direction {
    Incoming,
    Outgoing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Claim {
    Waiting(usize),
    Channel { slot: usize, direction: Direction },
    Rejection(usize),
}

#[derive(Clone, Copy)]
pub(super) struct Waiting {
    pub(super) number: Number,
    pub(super) challenge: [u8; 64],
    pub(super) expires: MonoInstant,
    pub(super) hard: Instant,
}

impl Waiting {
    pub(super) fn new(
        number: Number,
        challenge: [u8; 64],
        now: MonoInstant,
    ) -> Result<Self, Error> {
        let expires = MonoInstant(
            now.0
                .checked_add(CLOSED_PORT_MICROS)
                .ok_or(Error::Overflow)?,
        );
        let hard = Instant::now()
            .checked_add(Duration::from_micros(CLOSED_PORT_MICROS))
            .ok_or(Error::Overflow)?;
        Ok(Self {
            number,
            challenge,
            expires,
            hard,
        })
    }

    pub(super) fn expired(&self, now: MonoInstant) -> bool {
        now >= self.expires || Instant::now() >= self.hard
    }
}

#[derive(Default)]
struct Counts {
    channels: usize,
    waiting: usize,
}

/// Live claims have distinct budgets: incoming OPENs, peer rows, and pending
/// rejection frames. A wait moves to its channel row without releasing its CTN.
pub(super) struct Claims {
    numbers: HashMap<Number, Claim>,
    waiting: Vec<Waiting>,
    by_tunnel: Vec<Counts>,
    incoming: usize,
    limit: usize,
    cursor: usize,
}

impl Claims {
    pub(super) fn new(tunnels: usize, limit: usize) -> Result<Self, Error> {
        if limit == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            numbers: HashMap::new(),
            waiting: Vec::new(),
            by_tunnel: super::fixed(tunnels, Counts::default)?,
            incoming: 0,
            limit,
            cursor: 0,
        })
    }

    pub(super) fn get(&self, number: Number) -> Option<Claim> {
        self.numbers.get(&number).copied()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.numbers.is_empty()
    }

    pub(super) fn channel_count(&self, tunnel: usize) -> usize {
        self.by_tunnel[tunnel].channels
    }

    pub(super) fn endpoint_count(&self, tunnel: usize) -> usize {
        let counts = &self.by_tunnel[tunnel];
        counts.channels + counts.waiting
    }

    pub(super) fn reserve_channel(
        &mut self,
        number: Number,
        direction: Direction,
    ) -> Result<(), Error> {
        if self.numbers.contains_key(&number) {
            return Err(Error::Conflict);
        }
        if direction == Direction::Incoming && self.incoming == self.limit {
            return Err(Error::Capacity);
        }
        self.numbers.try_reserve(1).map_err(|_| Error::Capacity)
    }

    pub(super) fn insert_channel(&mut self, number: Number, slot: usize, direction: Direction) {
        let previous = self
            .numbers
            .insert(number, Claim::Channel { slot, direction });
        debug_assert!(
            previous.is_none(),
            "channel number was reserved before admission"
        );
        self.by_tunnel[number.tunnel].channels += 1;
        self.incoming += usize::from(direction == Direction::Incoming);
    }

    pub(super) fn retire_channel(&mut self, number: Number, slot: usize) -> Result<(), Error> {
        let Entry::Occupied(entry) = self.numbers.entry(number) else {
            return Err(Error::StaleGeneration);
        };
        let Claim::Channel {
            slot: original,
            direction,
        } = *entry.get()
        else {
            return Err(Error::StaleGeneration);
        };
        if original != slot {
            return Err(Error::StaleGeneration);
        }
        entry.remove();
        self.by_tunnel[number.tunnel].channels -= 1;
        self.incoming -= usize::from(direction == Direction::Incoming);
        Ok(())
    }

    pub(super) fn wait(&mut self, original: Waiting) -> Result<(), Error> {
        let number = original.number;
        self.reserve_channel(number, Direction::Incoming)?;
        self.waiting.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.numbers
            .insert(number, Claim::Waiting(self.waiting.len()));
        self.waiting.push(original);
        self.incoming += 1;
        self.by_tunnel[number.tunnel].waiting += 1;
        Ok(())
    }

    pub(super) fn waiting(&self, index: usize) -> &Waiting {
        &self.waiting[index]
    }

    pub(super) fn waiting_count(&self) -> usize {
        self.waiting.len()
    }

    pub(super) fn waiting_after(&self, offset: usize) -> (usize, &Waiting) {
        let index = self.cursor + offset;
        let index = if index < self.waiting.len() {
            index
        } else {
            index - self.waiting.len()
        };
        (index, &self.waiting[index])
    }

    pub(super) fn advance_waits(&mut self) {
        self.resume_waits_at(self.cursor + 1);
    }

    pub(super) fn resume_waits_at(&mut self, removed: usize) {
        self.cursor = if removed < self.waiting.len() {
            removed
        } else {
            0
        };
    }

    fn take_wait(&mut self, index: usize) -> Result<Number, Error> {
        let wait = self.waiting.get(index).ok_or(Error::StaleGeneration)?;
        let number = wait.number;
        if self.get(number) != Some(Claim::Waiting(index)) {
            return Err(Error::StaleGeneration);
        }
        let last = self.waiting.len() - 1;
        if index != last {
            let moved = self.waiting[last].number;
            let claim = self.numbers.get_mut(&moved).ok_or(Error::StaleGeneration)?;
            *claim = Claim::Waiting(index);
        }
        self.waiting.swap_remove(index);
        self.by_tunnel[number.tunnel].waiting -= 1;
        if self.cursor == self.waiting.len() {
            self.cursor = if index < self.waiting.len() { index } else { 0 };
        }
        Ok(number)
    }

    pub(super) fn forget_wait(&mut self, index: usize) -> Result<(), Error> {
        let number = self.take_wait(index)?;
        self.numbers.remove(&number);
        self.incoming -= 1;
        Ok(())
    }

    pub(super) fn bind_wait(&mut self, index: usize, slot: usize) -> Result<(), Error> {
        let number = self.take_wait(index)?;
        let claim = self
            .numbers
            .get_mut(&number)
            .ok_or(Error::StaleGeneration)?;
        *claim = Claim::Channel {
            slot,
            direction: Direction::Incoming,
        };
        self.by_tunnel[number.tunnel].channels += 1;
        Ok(())
    }

    pub(super) fn clear_waits(&mut self) -> Result<(), Error> {
        while !self.waiting.is_empty() {
            self.forget_wait(self.waiting.len() - 1)?;
        }
        Ok(())
    }

    pub(super) fn wait_deadlines(&self, deadlines: &mut Deadlines) {
        for wait in &self.waiting {
            deadlines.add_canonical(wait.expires);
            deadlines.add_native(wait.hard);
        }
    }

    pub(super) fn begin_rejection(&mut self, number: Number) -> Result<(), Error> {
        match self.numbers.get_mut(&number) {
            Some(Claim::Rejection(count)) => *count += 1,
            Some(_) => return Err(Error::Conflict),
            None => {
                self.numbers.try_reserve(1).map_err(|_| Error::Capacity)?;
                self.numbers.insert(number, Claim::Rejection(1));
            }
        }
        Ok(())
    }

    pub(super) fn finish_rejection(&mut self, number: Number) -> Result<(), Error> {
        let Entry::Occupied(mut entry) = self.numbers.entry(number) else {
            return Err(Error::StaleGeneration);
        };
        match entry.get_mut() {
            Claim::Rejection(1) => {
                entry.remove();
                Ok(())
            }
            Claim::Rejection(count) if *count > 1 => {
                *count -= 1;
                Ok(())
            }
            _ => Err(Error::StaleGeneration),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert exact held CTN generations"
    )]
    fn binding_a_wait_keeps_its_reservation_and_updates_moved_waits() -> Result<(), Error> {
        let mut claims = Claims::new(2, 2)?;
        let first = Number {
            tunnel: 0,
            allocation: 1,
            wire: 8,
        };
        let second = Number {
            tunnel: 1,
            allocation: 2,
            wire: 8,
        };
        let another = Number { wire: 9, ..first };
        claims.wait(Waiting::new(first, [7; 64], MonoInstant(42))?)?;
        claims.wait(Waiting::new(second, [3; 64], MonoInstant(43))?)?;
        assert_eq!(
            claims.wait(Waiting::new(first, [9; 64], MonoInstant(50))?),
            Err(Error::Conflict)
        );
        assert_eq!(claims.waiting(0).challenge, [7; 64]);

        claims.bind_wait(0, 11)?;
        assert_eq!(claims.get(second), Some(Claim::Waiting(0)));
        assert_eq!(
            claims.waiting(0).expires,
            MonoInstant(43 + CLOSED_PORT_MICROS)
        );
        assert_eq!(claims.channel_count(0), 1);
        assert_eq!(claims.endpoint_count(1), 1);
        assert_eq!(
            claims.reserve_channel(another, Direction::Incoming),
            Err(Error::Capacity)
        );
        assert_eq!(
            claims.retire_channel(first, 10),
            Err(Error::StaleGeneration)
        );
        assert_eq!(
            claims.reserve_channel(first, Direction::Incoming),
            Err(Error::Conflict)
        );

        claims.retire_channel(first, 11)?;
        claims.wait(Waiting::new(first, [9; 64], MonoInstant(50))?)?;
        claims.forget_wait(0)?;
        assert_eq!(claims.get(second), None);
        assert_eq!(claims.waiting_after(0).1.number, first);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert exact held CTN generations"
    )]
    fn last_rejection_callback_releases_only_its_original_tunnel_number() -> Result<(), Error> {
        let mut claims = Claims::new(1, 1)?;
        let original = Number {
            tunnel: 0,
            allocation: 1,
            wire: 8,
        };
        let replacement = Number {
            allocation: 2,
            ..original
        };
        for _ in 0..2 {
            claims.begin_rejection(original)?;
        }
        claims.finish_rejection(original)?;
        assert_eq!(
            claims.reserve_channel(original, Direction::Incoming),
            Err(Error::Conflict)
        );
        assert_eq!(
            claims.reserve_channel(original, Direction::Outgoing),
            Err(Error::Conflict)
        );
        claims.finish_rejection(original)?;
        claims.reserve_channel(replacement, Direction::Incoming)?;
        claims.insert_channel(replacement, 0, Direction::Incoming);
        assert_eq!(
            claims.finish_rejection(original),
            Err(Error::StaleGeneration)
        );
        assert_eq!(claims.channel_count(0), 1);
        assert_eq!(claims.begin_rejection(replacement), Err(Error::Conflict));
        claims.retire_channel(replacement, 0)?;
        assert!(claims.is_empty());
        Ok(())
    }
}

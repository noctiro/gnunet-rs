//! Pending output debt and its earliest deadline in FIFO order.
use super::{Role, Write};
use gnunet_service_runtime::framing::WriteProgress;
use gnunet_types::Error as Protocol;
use std::collections::VecDeque;
use tokio::time::Instant;

pub(super) struct Output {
    id: Write,
    pub(super) role: Role,
    pub(super) bytes: usize,
    bound: Instant,
}

pub(super) struct Outputs {
    items: VecDeque<Output>,
    front_len: usize,
    back_min: Option<Instant>,
}

impl Outputs {
    pub(super) fn new(limit: usize) -> Result<Self, Protocol> {
        let mut items = VecDeque::new();
        items
            .try_reserve_exact(limit)
            .map_err(|_| Protocol::Capacity)?;
        Ok(Self {
            items,
            front_len: 0,
            back_min: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.items.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[cfg(test)]
    pub(super) fn front_bytes(&self) -> Option<usize> {
        self.items.front().map(|output| output.bytes)
    }

    pub(super) fn push(&mut self, id: Write, role: Role, hard: Instant) {
        self.items.push_back(Output {
            id,
            role,
            bytes: 0,
            bound: hard,
        });
        self.back_min = Some(self.back_min.map_or(hard, |back| back.min(hard)));
    }

    pub(super) fn bound(&self, hard: Instant) -> Instant {
        let hard = self.back_min.map_or(hard, |back| back.min(hard));
        self.items
            .front()
            .filter(|_| self.front_len != 0)
            .map_or(hard, |front| front.bound.min(hard))
    }

    pub(super) fn written(&mut self, progress: &WriteProgress<Write>) -> Result<Role, Protocol> {
        let output = self.items.front_mut().ok_or(Protocol::Stale)?;
        if output.id != progress.origin {
            return Err(Protocol::Stale);
        }
        output.bytes = output
            .bytes
            .checked_add(progress.bytes)
            .ok_or(Protocol::Overflow)?;
        let role = output.role;
        if progress.complete {
            self.items.pop_front();
            if self.front_len == 0 {
                self.prepare_front();
            } else {
                self.front_len -= 1;
            }
        }
        Ok(role)
    }

    fn prepare_front(&mut self) {
        // Each output joins the front batch at most once. Its deadline field
        // then holds the minimum through the end of that batch. The back batch
        // retains individual deadlines until it becomes the new front.
        let mut items = self.items.iter_mut().rev();
        if let Some(last) = items.next() {
            let mut bound = last.bound;
            for output in items {
                bound = bound.min(output.bound);
                output.bound = bound;
            }
        }
        self.front_len = self.items.len();
        self.back_min = None;
    }

    pub(super) fn drain(&mut self) -> impl Iterator<Item = Output> + '_ {
        self.front_len = 0;
        self.back_min = None;
        self.items.drain(..)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn bounds_follow_partial_writes_and_retirement() -> Result<(), Box<dyn std::error::Error>> {
        let mut outputs = Outputs::new(4)?;
        let now = Instant::now();
        let at = |seconds| now + Duration::from_secs(seconds);
        let hard = at(100);
        let push = |outputs: &mut Outputs, serial, seconds| {
            outputs.push(Write { serial }, Role::Control, at(seconds));
        };
        let written = |outputs: &mut Outputs, serial, complete| {
            outputs.written(&WriteProgress {
                origin: Write { serial },
                bytes: 7,
                complete,
            })
        };

        push(&mut outputs, 1, 8);
        push(&mut outputs, 2, 3);
        push(&mut outputs, 3, 3);
        push(&mut outputs, 4, 12);
        if outputs.bound(hard) != at(3) {
            return Err("later outputs can expire first".into());
        }
        written(&mut outputs, 1, true)?;
        written(&mut outputs, 2, true)?;
        written(&mut outputs, 3, false)?;
        if outputs.bound(hard) != at(3)
            || !matches!(written(&mut outputs, 4, true), Err(Protocol::Stale))
        {
            return Err("a partial or mismatched write displaced the original bound".into());
        }

        push(&mut outputs, 5, 1);
        push(&mut outputs, 6, 40);
        written(&mut outputs, 3, true)?;
        written(&mut outputs, 4, true)?;
        if outputs.bound(hard) != at(1) {
            return Err("new outputs lost their earlier bound".into());
        }
        written(&mut outputs, 5, true)?;
        if outputs.bound(hard) != at(40) || outputs.bound(at(5)) != at(5) {
            return Err("write completion or the earlier input bound was ignored".into());
        }

        written(&mut outputs, 6, false)?;
        push(&mut outputs, 7, 10);
        if !outputs.drain().map(|output| output.bytes).eq([7, 0]) {
            return Err("retirement changed the order or size of original output prefixes".into());
        }
        push(&mut outputs, 8, 90);
        if outputs.bound(hard) != at(90) {
            return Err("an old bound crossed retirement".into());
        }
        Ok(())
    }
}

//! The C NAT client associates each removal with the newest ADD for that
//! sockaddr, regardless of class. Track that order on one physical stream.
use gnunet_nat::{
    address::SocketAddress,
    state::{Advertised, EventKind},
};
use gnunet_resources::try_reserve_bounded;
use gnunet_types::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    Done,
    Send { kind: EventKind, revisit: bool },
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Layer {
    Visible,
    /// A one-shot hint was written above this lease and cannot be replayed.
    BelowHint,
    /// Removed from the wire; restore only if the provider still owns it.
    Withdrawn,
}

pub(super) struct Delivery {
    leases: Vec<(Advertised, Layer)>,
    limit: usize,
    /// Only a compensating REMOVE may leave a restoration obligation.
    restore_on_write: Option<Advertised>,
}

impl Delivery {
    pub(super) const fn new(limit: usize) -> Self {
        Self {
            leases: Vec::new(),
            limit,
            restore_on_write: None,
        }
    }

    /// Plan one frame when the previous frame has left this stream's queue.
    /// Planning an ADD reserves storage, so discarding it before writing its
    /// first byte does not commit a lease and needs no rollback.
    pub(super) fn plan(
        &mut self,
        trigger: EventKind,
        desired: &[Advertised],
    ) -> Result<Step, Error> {
        self.restore_on_write = None;
        let EventKind::AddressChange { added, value } = trigger else {
            return Ok(Step::Send {
                kind: trigger,
                revisit: false,
            });
        };
        if added {
            if desired.contains(&value) && !self.leases.iter().any(|(lease, _)| *lease == value) {
                try_reserve_bounded(&mut self.leases, self.limit, 1)?;
                return Ok(change(true, value, false));
            }
            return Ok(Step::Done);
        }
        // Release the context of this actual REMOVE even if the provider has
        // since re-added it. Its next ADD has a later place in the event stream;
        // retaining the old lease could exhaust the bound on an intervening ADD.
        let address = value.address;
        let mut restore = None;
        self.leases.retain(|(lease, layer)| {
            if *layer != Layer::Withdrawn || lease.address != address {
                true
            } else if desired.contains(lease) {
                restore.get_or_insert(*lease);
                true
            } else {
                false
            }
        });
        if let Some(target) = self
            .leases
            .iter()
            .position(|(lease, layer)| *lease == value && *layer != Layer::Withdrawn)
        {
            // A hint has no corresponding REMOVE. Crossing it would consume
            // its application context; never synthesize another hint to repair it.
            let mut newest = value;
            for &(lease, layer) in &self.leases[target..] {
                if lease.address != address {
                    continue;
                }
                match layer {
                    Layer::BelowHint => return Err(Error::StaleGeneration),
                    Layer::Visible => newest = lease,
                    Layer::Withdrawn => {}
                }
            }
            self.restore_on_write = (newest != value).then_some(newest);
            return Ok(change(false, newest, newest != value || restore.is_some()));
        }
        // Restore peeled classes in their original insertion order. Other
        // classes still have their own ADD trigger and must not jump over hints.
        Ok(restore.map_or(Step::Done, |lease| change(true, lease, true)))
    }

    /// Commit only a completely written frame. No allocation occurs here.
    pub(super) fn written(&mut self, kind: EventKind) -> Result<(), Error> {
        match kind {
            EventKind::AddressChange { added: true, value } => {
                if let Some(i) = self.leases.iter().position(|(lease, _)| *lease == value) {
                    if self.leases[i].1 != Layer::Withdrawn {
                        return Err(Error::StaleGeneration);
                    }
                    self.leases.remove(i);
                } else if self.leases.len() >= self.limit
                    || self.leases.len() == self.leases.capacity()
                {
                    return Err(Error::Capacity);
                }
                self.leases.push((value, Layer::Visible));
            }
            EventKind::AddressChange {
                added: false,
                value,
            } => {
                let i = self.top(value.address).ok_or(Error::StaleGeneration)?;
                if self.leases[i] != (value, Layer::Visible) {
                    return Err(Error::StaleGeneration);
                }
                if self.restore_on_write.take() == Some(value) {
                    self.leases[i].1 = Layer::Withdrawn;
                } else {
                    self.leases.remove(i);
                }
            }
            EventKind::GlobalHint { ip } => {
                if let Some(i) = self.top(SocketAddress::V4 { ip, port: 0 }) {
                    self.leases[i].1 = Layer::BelowHint;
                }
            }
            EventKind::Reverse { .. } => {}
        }
        Ok(())
    }

    fn top(&self, address: SocketAddress) -> Option<usize> {
        self.leases
            .iter()
            .rposition(|(lease, layer)| lease.address == address && *layer != Layer::Withdrawn)
    }
}

fn change(added: bool, value: Advertised, revisit: bool) -> Step {
    Step::Send {
        kind: EventKind::AddressChange { added, value },
        revisit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_wire::official::nat::AddressClass;

    const IP: [u8; 4] = [192, 0, 2, 7];
    fn lease(port: u16, class: AddressClass) -> Advertised {
        Advertised {
            address: SocketAddress::V4 { ip: IP, port },
            class,
        }
    }
    fn add(value: Advertised) -> EventKind {
        EventKind::AddressChange { added: true, value }
    }
    fn remove(value: Advertised) -> EventKind {
        EventKind::AddressChange {
            added: false,
            value,
        }
    }
    fn write_trigger(
        delivery: &mut Delivery,
        trigger: EventKind,
        desired: &[Advertised],
        expected: &[EventKind],
    ) -> Result<(), Error> {
        let mut frames = expected.iter().copied();
        while let Step::Send { kind, revisit } = delivery.plan(trigger, desired)? {
            assert_eq!(Some(kind), frames.next());
            delivery.written(kind)?;
            if !revisit {
                break;
            }
        }
        assert_eq!(frames.next(), None);
        Ok(())
    }

    #[test]
    fn buried_removal_preserves_other_contexts_and_restores_in_order() -> Result<(), Error> {
        let a = lease(8000, AddressClass::LAN);
        let b = lease(8000, AddressClass::WLAN);
        let c = lease(8000, AddressClass::MANUAL);
        let other = lease(8001, AddressClass::LAN);
        let mut d = Delivery::new(4);
        for value in [a, b, other, c] {
            write_trigger(&mut d, add(value), &[a, b, other, c], &[add(value)])?;
        }
        write_trigger(
            &mut d,
            remove(a),
            &[b, other, c],
            &[remove(c), remove(b), remove(a), add(b), add(c)],
        )?;
        write_trigger(&mut d, remove(c), &[b, other], &[remove(c)])?;
        write_trigger(&mut d, remove(other), &[b], &[remove(other)])?;
        write_trigger(&mut d, remove(b), &[], &[remove(b)])?;
        Ok(())
    }

    #[test]
    fn disappearing_unwritten_add_never_removes_peer_context() -> Result<(), Error> {
        let value = lease(5000, AddressClass::GLOBAL);
        let mut d = Delivery::new(1);
        assert_eq!(d.plan(add(value), &[value])?, change(true, value, false));
        // No complete physical write; nothing exists in the peer yet.
        write_trigger(&mut d, add(value), &[], &[])?;
        write_trigger(&mut d, remove(value), &[], &[])?;
        write_trigger(&mut d, add(value), &[value], &[add(value)])?;
        Ok(())
    }

    #[test]
    fn reused_slot_follows_event_order_even_when_provider_snapshot_is_ahead() -> Result<(), Error> {
        let a = lease(1000, AddressClass::LAN);
        let b = lease(2000, AddressClass::GLOBAL);
        let mut d = Delivery::new(1);
        write_trigger(&mut d, add(a), &[a], &[add(a)])?;
        // A -> B -> A before the original REMOVE is considered.
        assert_eq!(d.plan(remove(a), &[a])?, change(false, a, false));
        d.written(remove(a))?;
        // A -> B again while the earlier ADD for B is waiting.
        write_trigger(&mut d, add(b), &[b], &[add(b)])?;
        write_trigger(&mut d, remove(b), &[b], &[remove(b)])?;
        write_trigger(&mut d, add(a), &[b], &[])?;
        write_trigger(&mut d, remove(a), &[b], &[])?;
        write_trigger(&mut d, add(b), &[b], &[add(b)])?;
        Ok(())
    }

    #[test]
    fn retired_provider_during_unwind_is_not_restored() -> Result<(), Error> {
        let a = lease(5000, AddressClass::LAN);
        let b = lease(5000, AddressClass::MANUAL);
        let mut d = Delivery::new(2);
        write_trigger(&mut d, add(a), &[a, b], &[add(a)])?;
        write_trigger(&mut d, add(b), &[a, b], &[add(b)])?;
        assert_eq!(d.plan(remove(a), &[b])?, change(false, b, true));
        d.written(remove(b))?;
        write_trigger(&mut d, remove(a), &[], &[remove(a)])?;
        write_trigger(&mut d, remove(b), &[], &[])?;
        Ok(())
    }

    #[test]
    fn hint_only_obstructs_older_leases_on_its_exact_socket() -> Result<(), Error> {
        let lower = lease(0, AddressClass::MANUAL);
        let upper = lease(0, AddressClass::GLOBAL);
        let other = lease(53, AddressClass::GLOBAL);
        let hint = EventKind::GlobalHint { ip: IP };
        let mut d = Delivery::new(3);
        write_trigger(&mut d, hint, &[], &[hint])?;
        write_trigger(&mut d, add(other), &[other, lower], &[add(other)])?;
        write_trigger(&mut d, add(lower), &[other, lower], &[add(lower)])?;
        write_trigger(&mut d, hint, &[other, lower], &[hint])?;
        write_trigger(&mut d, add(upper), &[other, lower, upper], &[add(upper)])?;
        write_trigger(&mut d, remove(other), &[lower, upper], &[remove(other)])?;
        assert_eq!(d.plan(remove(lower), &[upper]), Err(Error::StaleGeneration));
        write_trigger(&mut d, remove(upper), &[lower], &[remove(upper)])?;
        Ok(())
    }
}

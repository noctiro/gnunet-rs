//! Queue observations ordered by the original route serial.

use super::super::{Callbacks, PeerId, Route, Routes, copy};
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::transport_monitor::{Monitor, Response};

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Pending {
    messages: u32,
    bytes: u32,
}

impl Pending {
    fn record(&mut self, bytes: usize) -> Result<(), Error> {
        let bytes = u32::try_from(bytes).map_err(|_| Error::Overflow)?;
        self.messages = self.messages.checked_add(1).ok_or(Error::Overflow)?;
        self.bytes = self.bytes.checked_add(bytes).ok_or(Error::Overflow)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Facts {
    peer: PeerId,
    network: u32,
    status: i32,
    last_validation: u64,
    valid_until: u64,
    next_validation: u64,
    rtt: u64,
    pending: Pending,
}

impl Facts {
    fn capture(route: &Route, pending: Pending) -> Self {
        Self {
            peer: route.description.peer,
            network: route.description.network,
            status: route.description.status as i32,
            last_validation: route.monitor_last_validation,
            valid_until: route.monitor_valid_until,
            next_validation: route.monitor_next_validation,
            rtt: route.monitor_rtt.unwrap_or(u64::MAX),
            pending,
        }
    }

    fn report(self, address: &[u8]) -> Monitor<'_> {
        Monitor {
            peer: self.peer.0,
            network: self.network,
            status: self.status,
            last_validation: self.last_validation,
            valid_until: self.valid_until,
            next_validation: self.next_validation,
            rtt: self.rtt,
            pending_messages: self.pending.messages,
            pending_bytes: self.pending.bytes,
            address,
        }
    }
}

struct Row {
    serial: u64,
    facts: Facts,
    address: Vec<u8>,
}

impl Row {
    fn down(&self) -> Monitor<'_> {
        Monitor {
            status: -1,
            pending_messages: 0,
            pending_bytes: 0,
            ..self.facts.report(&self.address)
        }
    }
}

pub(super) struct Current<'a> {
    routes: &'a Routes,
    pending: &'a [Pending],
}

impl<'a> Current<'a> {
    fn scan(
        routes: &'a Routes,
        callbacks: &Callbacks,
        pending: &'a mut Vec<Pending>,
        byte_limit: usize,
    ) -> Result<Self, Error> {
        pending.clear();
        if !callbacks.is_empty() {
            pending
                .try_reserve_exact(routes.len())
                .map_err(|_| Error::Capacity)?;
            pending.resize(routes.len(), Pending::default());
            for attempt in callbacks.iter().filter(|attempt| !attempt.retired) {
                if let Some(index) = routes.position(attempt.key.route) {
                    pending[index].record(attempt.bytes)?;
                }
            }
        }

        let current = Self { routes, pending };
        let mut retained = 0usize;
        for (route, facts) in current.iter() {
            let bytes = Response::Monitor(facts.report(&route.address)).encoded_len()?;
            retained = retained.checked_add(bytes).ok_or(Error::Overflow)?;
            if retained > byte_limit {
                return Err(Error::Capacity);
            }
        }
        Ok(current)
    }

    fn iter(&self) -> impl ExactSizeIterator<Item = (&'a Route, Facts)> + '_ {
        self.routes.iter().enumerate().map(|(i, route)| {
            let pending = self.pending.get(i).copied().unwrap_or_default();
            (route, Facts::capture(route, pending))
        })
    }

    pub(super) fn reports(&self) -> impl ExactSizeIterator<Item = Monitor<'a>> + '_ {
        self.iter()
            .map(|(route, facts)| facts.report(&route.address))
    }
}

/// Retains only the original address and the last reported facts for each live
/// queue. Each subscriber accounts for its pending encoded output, even when
/// several subscribers retain the same immutable frame.
#[derive(Default)]
pub(super) struct Queues {
    rows: Vec<Row>,
    pending: Vec<Pending>,
}

impl Queues {
    pub(super) fn update(
        &mut self,
        routes: &Routes,
        callbacks: &Callbacks,
        byte_limit: usize,
        mut notify: impl FnMut(Monitor<'_>),
    ) -> Result<(), Error> {
        let current = Current::scan(routes, callbacks, &mut self.pending, byte_limit)?;
        self.rows
            .try_reserve_exact(routes.len().saturating_sub(self.rows.len()))
            .map_err(|_| Error::Capacity)?;

        // Survivors keep their creation order, and new serials are appended.
        // Report removals before changes, even if an earlier row also changed.
        let mut live = routes.iter().peekable();
        self.rows.retain(|old| {
            if live.next_if(|route| route.serial == old.serial).is_some() {
                true
            } else {
                notify(old.down());
                false
            }
        });

        let mut current = current.iter();
        for (old, (route, facts)) in self.rows.iter_mut().zip(&mut current) {
            debug_assert_eq!(old.serial, route.serial);
            if old.facts != facts {
                notify(facts.report(&old.address));
                old.facts = facts;
            }
        }
        for (route, facts) in current {
            let address = copy(&route.address)?;
            notify(facts.report(&address));
            self.rows.push(Row {
                serial: route.serial,
                facts,
                address,
            });
        }
        Ok(())
    }

    pub(super) fn reports(&self) -> impl ExactSizeIterator<Item = Monitor<'_>> {
        self.rows.iter().map(|row| row.facts.report(&row.address))
    }

    pub(super) fn once<R>(
        routes: &Routes,
        callbacks: &Callbacks,
        byte_limit: usize,
        read: impl FnOnce(Current<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let mut pending = Vec::new();
        let current = Current::scan(routes, callbacks, &mut pending, byte_limit)?;
        read(current)
    }
}

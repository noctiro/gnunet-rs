//! Original local IPC request authority and retirement.

use super::{Engine, Tables};
use crate::{
    Client, ClientState, Destination, Effect, Lease, Loss, Origin, Outcome, Prepared, Reference,
    Request, RequestInfo, request_storage::RequestIndex,
};
use core::fmt;
use gnunet_types::Error;

impl Tables<'_, '_> {
    pub(super) fn client_mut(&mut self, owner: Reference) -> Option<&mut ClientState> {
        self.clients
            .get_mut(owner.row)?
            .state
            .as_mut()
            .filter(|client| client.serial == owner.serial)
    }

    pub(super) fn set_request_status(
        &mut self,
        request: Reference,
        status: Outcome,
    ) -> Result<(), Error> {
        let state = self.requests.request_mut(request)?;
        let owner = state.client;
        let became_terminal = status.terminal() && !state.status.terminal();
        state.status = status;
        if matches!(status, Outcome::Buffered | Outcome::Canceled) {
            state.attempt = None;
        }
        if (status.terminal() || status == Outcome::Buffered)
            && let Some(client) = self.client_mut(owner)
        {
            if became_terminal {
                client.requests.note_settled();
            }
            if client.pending == Some(request) {
                client.pending = None;
            }
        }
        Ok(())
    }
}

/// Receipt for one stopped client and its original requests.
///
/// Dropping this receipt leaves requests that have not been retired available
/// through their original tokens.
pub struct ClientLoss<'engine, 'id, 'store, 'bytes> {
    engine: &'engine mut Engine<'id, 'store, 'bytes>,
    report: Loss,
    next: Option<RequestIndex>,
}

impl fmt::Debug for ClientLoss<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientLoss")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

impl<'id> ClientLoss<'_, 'id, '_, '_> {
    /// Outcomes observed when the original connection stopped.
    #[must_use]
    pub const fn report(&self) -> Loss {
        self.report
    }

    /// Release the next original request while preserving its logical lease.
    ///
    /// # Errors
    /// Returns an error if the original request cannot be settled.
    pub fn retire_next(&mut self) -> Result<Option<(Request<'id>, RequestInfo<'id>)>, Error> {
        let Some(index) = self.next else {
            return Ok(None);
        };
        let (reference, next) = self.engine.store.requests.entry(index)?;
        let request = Request(self.engine.handle(reference));
        let info = self.engine.request_info(request)?;
        self.engine.retire_request(request)?;
        self.next = next;
        Ok(Some((request, info)))
    }
}

impl<'id, 'store, 'bytes> Engine<'id, 'store, 'bytes> {
    /// Attach an actual accepted local connection.
    pub fn attach_client(&mut self) -> Result<Client<'id>, Error> {
        let row = self
            .store
            .clients
            .iter()
            .position(|client| client.state.is_none())
            .ok_or(Error::Capacity)?;
        let serial = self.serial()?;
        self.store.clients[row].state = Some(ClientState {
            serial,
            pending: None,
            requests: Default::default(),
        });
        Ok(Client(self.handle(Reference { row, serial })))
    }

    /// Prepare one original response in this connection's admission order.
    /// Only one response per connection may have a native attempt at a time.
    pub fn prepare_client(
        &mut self,
        client: Client<'id>,
    ) -> Result<Option<Prepared<'_, 'id>>, Error> {
        let owner = self.client_ref(client)?;
        let state = self.store.clients[owner.row]
            .state
            .as_ref()
            .ok_or(Error::StaleGeneration)?;
        if state.pending.is_some() {
            return Ok(None);
        }
        let next = self
            .store
            .requests
            .for_client(state.requests)
            .find_map(|(r, s)| (s.status == Outcome::Buffered && !s.canceled).then_some(r));
        let Some(reference) = next else {
            return Ok(None);
        };
        let serial = self.serial()?;
        let state = self.store.requests.request_mut(reference)?;
        state.status = Outcome::Prepared;
        state.attempt = Some(serial);
        self.store.clients[owner.row]
            .state
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .pending = Some(reference);
        Ok(Some(Prepared {
            effect: Effect {
                origin: Origin::Request(reference),
                destination: Destination::Client(client),
                serial,
            },
            bytes: &state.bytes[..usize::from(state.len)],
        }))
    }

    /// Suppress new callback admissions for this request without changing its lease.
    pub fn cancel_request(&mut self, request: Request<'id>) -> Result<(), Error> {
        let reference = self.reference(request.0)?;
        let state = self.store.requests.request_mut(reference)?;
        state.canceled = true;
        if state.status == Outcome::Buffered {
            self.store
                .set_request_status(reference, Outcome::Canceled)?;
        }
        Ok(())
    }

    /// Stop an original local connection after its physical source has closed.
    ///
    /// The client slot is released immediately. The returned receipt can retire
    /// the stopped generation's requests; address leases remain independent.
    pub fn client_lost(
        &mut self,
        client: Client<'id>,
        reason: Error,
    ) -> Result<ClientLoss<'_, 'id, 'store, 'bytes>, Error> {
        let owner = self.client_ref(client)?;
        let list = self.store.clients[owner.row]
            .state
            .as_ref()
            .ok_or(Error::StaleGeneration)?
            .requests;
        let report = self.store.requests.mark_lost(list, reason)?;
        self.store.clients[owner.row].state = None;
        Ok(ClientLoss {
            engine: self,
            report,
            next: list.first(),
        })
    }

    /// Find one settled request to retire from this active connection.
    pub fn settled_request(&self, client: Client<'id>) -> Result<Option<Request<'id>>, Error> {
        let owner = self.client_ref(client)?;
        let list = self.store.clients[owner.row]
            .state
            .as_ref()
            .ok_or(Error::StaleGeneration)?
            .requests;
        Ok(self
            .store
            .requests
            .settled(list)
            .map(|reference| Request(self.handle(reference))))
    }

    /// Release a settled original request without revoking its address lease.
    pub fn retire_request(&mut self, request: Request<'id>) -> Result<(), Error> {
        let reference = self.reference(request.0)?;
        let owner = self.store.requests.request(reference)?.client;
        let Tables {
            clients, requests, ..
        } = &mut self.store;
        let client = clients
            .get_mut(owner.row)
            .and_then(|slot| slot.state.as_mut())
            .filter(|client| client.serial == owner.serial);
        requests.remove(reference, client.map(|client| &mut client.requests))
    }

    /// Inspect the original owning connection even after source loss.
    pub fn request_client(&self, request: Request<'id>) -> Result<Client<'id>, Error> {
        let reference = self.reference(request.0)?;
        let state = self.store.requests.request(reference)?;
        Ok(Client(self.handle(state.client)))
    }

    /// Inspect the original response and the separately retained lease.
    pub fn request_info(&self, request: Request<'id>) -> Result<RequestInfo<'id>, Error> {
        let reference = self.reference(request.0)?;
        let state = self.store.requests.request(reference)?;
        Ok(RequestInfo {
            request_id: state.id,
            lease: state
                .lease
                .filter(|r| {
                    self.store
                        .leases
                        .get(r.row)
                        .is_some_and(|lease| lease.serial == r.serial)
                })
                .map(|r| Lease(self.handle(r))),
            canceled: state.canceled,
            outcome: state.status,
        })
    }

    /// Enumerate all retained requests for inspection. Order is unspecified.
    pub fn requests(&self) -> impl Iterator<Item = Request<'id>> + '_ {
        self.store
            .requests
            .iter()
            .map(|reference| Request(self.handle(reference)))
    }
}

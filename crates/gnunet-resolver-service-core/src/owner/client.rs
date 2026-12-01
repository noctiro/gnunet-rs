//! Retire physical client authority and its local resource pins.

use super::{ClientId, Lifecycle, LookupId, PairId, Resolver, State, StoredEffect};
use gnunet_types::Error;

impl State<'_> {
    pub(super) fn disconnect(
        &mut self,
        scope: PairId,
        client: ClientId,
        reason: Option<Error>,
    ) -> Result<(), Error> {
        let index = self.known_client(scope, client)?;
        if reason.is_none()
            && self.lifecycle == Lifecycle::Draining
            && self.clients.present_count() == 1
        {
            // Stop retires every transport when the final physical client has gone.
            self.shutdown();
            return Ok(());
        }

        let table = &self.lookups;
        let owns = |effect: &StoredEffect| match effect {
            StoredEffect::Output { client: target, .. }
            | StoredEffect::Close { client: target, .. } => *target == client,
            StoredEffect::Query { lookup, .. } | StoredEffect::SystemQuery(lookup) => {
                lookup.scope == scope
                    && table
                        .get(lookup.id)
                        .is_ok_and(|active| active.client == client)
            }
            _ => false,
        };
        let lookups = table
            .newest_first()
            .filter(|(_, active)| active.client == client);
        let effects = self
            .effects
            .including_lease(&self.current)
            .filter(|effect| owns(effect));
        let cancellations = self.cleanups.reserve(
            lookups
                .clone()
                .filter_map(|(id, active)| active.source.cancellation(LookupId { scope, id })),
            self.current.as_ref(),
        )?;
        let payload_pins = effects.clone().filter_map(StoredEffect::payload_pin).chain(
            lookups
                .flat_map(|(_, active)| active.source.pins())
                .flatten(),
        );
        let payloads = self.cache.pool.reserve_release_batch(payload_pins)?;
        {
            let questions = self
                .questions
                .reserve_release_batch(effects.filter_map(StoredEffect::question_pin))?;
            payloads.publish();
            if let Some(questions) = questions {
                questions.publish();
            }
        }
        cancellations.publish();
        // Resolve queued and leased starts before removing their lookup slots.
        self.effects.discard(&mut self.current, owns);
        self.lookups.retire_client(client);
        self.clients.retire(index, reason);
        Ok(())
    }

    pub(super) fn finish_draining(&mut self) {
        if self.lifecycle == Lifecycle::Draining && self.clients.present_count() == 0 {
            self.shutdown();
        }
    }

    fn shutdown(&mut self) {
        self.effects.clear();
        self.cleanups.clear();
        self.current = None;
        self.clients.reset();
        self.lookups.reset();
        self.cache.discard_until_reset();
        self.questions.discard_until_reset();
        self.search = None;
        self.search_ignored = false;
        self.lifecycle = Lifecycle::StopPending;
    }
}

impl Resolver<'_> {
    /// Revoke a physically closed client and queue its original backend cancellations.
    ///
    /// # Errors
    /// A stale identity or failed cleanup reservation leaves the owner unchanged.
    /// Pending ordinary replies do not consume cancellation capacity.
    pub fn disconnect(&mut self, client: ClientId) -> Result<(), Error> {
        self.state.disconnect(self.scope, client, None)
    }

    /// Refuse new clients while existing clients retain their authority until EOF.
    ///
    /// # Errors
    /// Returns `Closed` after final shutdown.
    pub fn begin_soft_shutdown(&mut self) -> Result<(), Error> {
        self.state.open()?;
        self.state.lifecycle = Lifecycle::Draining;
        self.state.finish_draining();
        Ok(())
    }

    /// Revoke all authority and publish one Stop obligation for the host.
    pub fn shutdown(&mut self) {
        if !self.is_closed() {
            self.state.shutdown();
        }
    }
}

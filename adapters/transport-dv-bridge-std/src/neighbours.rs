//! Bind eligible direct queue leases to their original actor neighbours.

use super::{Actor, Error, Protocol, engine};
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};
use gnunet_transport_dv_runtime_host::Neighbour;

pub(super) struct Neighbours<'id> {
    bindings: Vec<Neighbour<'id>>,
    observed: Option<engine::DirectQueueObservation>,
    limit: usize,
}

impl<'id> Neighbours<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Protocol> {
        validate_array_capacity::<Neighbour<'id>>(limit)?;
        Ok(Self {
            bindings: Vec::new(),
            observed: None,
            limit,
        })
    }

    fn by_admission(&self, queue: &engine::DirectQueue) -> Option<&Neighbour<'id>> {
        let i = self
            .bindings
            .binary_search_by_key(&queue.admission_order(), |row| {
                row.direct_queue().admission_order()
            })
            .ok()?;
        Some(&self.bindings[i])
    }

    pub(super) fn for_queue(&self, queue: &engine::DirectQueue) -> Option<&Neighbour<'id>> {
        self.by_admission(queue)
            .filter(|bound| bound.direct_queue() == queue)
    }

    pub(super) fn queue_for(&self, neighbour: &Neighbour<'id>) -> Option<&engine::DirectQueue> {
        self.by_admission(neighbour.direct_queue())
            .filter(|bound| *bound == neighbour)
            .map(Neighbour::direct_queue)
    }

    pub(super) fn reconcile<const N: usize>(
        &mut self,
        queues: engine::DirectQueues<'_>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<bool, Error> {
        if self
            .observed
            .as_ref()
            .is_some_and(|original| queues.unchanged_since(original))
        {
            return Ok(false);
        }
        // Refusal may leave a partial result. Only publish a completed view.
        self.observed = None;
        let removed = self.detach_stale(queues, actor)?;
        let added = self.attach_new(queues, actor)?;
        if self.bindings.is_empty() {
            self.bindings = Vec::new();
        }
        self.observed = queues.observation();
        Ok(removed || added)
    }

    fn detach_stale<const N: usize>(
        &mut self,
        queues: engine::DirectQueues<'_>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<bool, Error> {
        let original = self.bindings.len();
        let mut current = queues.iter().peekable();
        let mut refusal = None;
        self.bindings.retain(|neighbour| {
            if refusal.is_some() {
                return true;
            }
            let direct = neighbour.direct_queue();
            while current
                .next_if(|queue| queue.admission_order() < direct.admission_order())
                .is_some()
            {}
            if current.next_if(|queue| queue == direct).is_some() {
                return true;
            }
            match actor.detach(neighbour) {
                Ok(()) => false,
                Err(error) => {
                    refusal = Some(error);
                    // Detach can remove the neighbour before cleanup refuses.
                    actor.has_neighbour(neighbour)
                }
            }
        });
        refusal.map_or(Ok(self.bindings.len() != original), |error| {
            Err(error.into())
        })
    }

    fn attach_new<const N: usize>(
        &mut self,
        queues: engine::DirectQueues<'_>,
        actor: &mut Actor<'id, '_, '_, '_, '_, N>,
    ) -> Result<bool, Error> {
        let retained = self.bindings.len();
        let mut next = 0;
        let mut interleaved = false;
        let result = (|| {
            for queue in queues.iter() {
                // The retained prefix is an ordered subset of this same view.
                if next < retained && self.bindings[next].direct_queue() == &queue {
                    next += 1;
                    continue;
                }
                try_reserve_bounded(&mut self.bindings, self.limit, 1)?;
                let neighbour = actor.attach(queue, true)?;
                self.bindings.push(neighbour);
                interleaved |= next < retained;
            }
            Ok(self.bindings.len() != retained)
        })();
        // An older queue can become eligible after a newer one was attached.
        // Keep the ordered ledger even if a later attachment was refused.
        if interleaved {
            self.bindings
                .sort_unstable_by_key(|row| row.direct_queue().admission_order());
        }
        result
    }
}

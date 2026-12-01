//! Original commands of the single FIFO storage worker.
use crate::worker::{Command, Completion, Job, Worker};
use gnunet_peerstore::{Client, Scan, Service, Store};
use gnunet_types::Error;
use gnunet_wire::official::FrameInput;
use std::collections::{HashSet, VecDeque};

#[derive(Clone, Copy)]
pub(super) enum Effect<'id> {
    Store(Store<'id>),
    Scan(Scan<'id>),
    Expire,
}

impl<'id> Effect<'id> {
    pub(super) fn client(self) -> Option<Client<'id>> {
        match self {
            Self::Store(store) => Some(store.client()),
            Self::Scan(scan) => Some(scan.client()),
            Self::Expire => None,
        }
    }
}

pub(super) struct Work<'id> {
    pub(super) job: Job,
    pub(super) effect: Effect<'id>,
}

pub(super) struct Jobs<'id> {
    queue: VecDeque<Work<'id>>,
    ready: Option<Completion>,
    // All effects come from one core domain. Its serials are never reused.
    clients: HashSet<u64>,
    expiring: bool,
    limit: usize,
}

impl<'id> Jobs<'id> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            ready: None,
            clients: HashSet::new(),
            expiring: false,
            limit,
        }
    }

    pub(super) fn has_client(&self, client: Client<'id>) -> bool {
        self.clients.contains(&client.value())
    }

    pub(super) fn available(&self, client: Option<Client<'id>>) -> bool {
        self.has_capacity() && !client.map_or(self.expiring, |client| self.has_client(client))
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.queue.len() < self.limit
    }

    /// Secure tracking before exposing the command to the worker.
    pub(super) fn submit(
        &mut self,
        worker: &mut Worker,
        command: Command,
        effect: Effect<'id>,
    ) -> Result<(), Error> {
        self.reserve(effect.client())?;
        let (job, ()) = worker.submit(|| Ok((command, ())))?;
        self.admitted(job, effect);
        Ok(())
    }

    /// Transfer the original RX allocation only when both job budgets are secured.
    pub(super) fn submit_store(
        &mut self,
        worker: &mut Worker,
        core: &mut Service<'id, '_, '_>,
        client: Client<'id>,
        input: &mut FrameInput<'_>,
    ) -> Result<(), Error> {
        self.reserve(Some(client))?;
        let (job, effect) = worker.submit(|| {
            let (effect, frame) = core.begin_store_frame(client, input)?;
            Ok((Command::Store(frame), Effect::Store(effect)))
        })?;
        self.admitted(job, effect);
        Ok(())
    }

    pub(super) fn submit_scan(
        &mut self,
        worker: &mut Worker,
        core: &mut Service<'id, '_, '_>,
        scan: Scan<'id>,
    ) -> Result<(), Error> {
        self.reserve(Some(scan.client()))?;
        let (job, effect) = worker.submit(|| {
            let query = core.start_scan_query(scan)?;
            Ok((Command::Scan(query), Effect::Scan(scan)))
        })?;
        self.admitted(job, effect);
        Ok(())
    }

    fn reserve(&mut self, client: Option<Client<'id>>) -> Result<(), Error> {
        if !self.available(client) {
            return Err(Error::WouldBlock);
        }
        self.queue.try_reserve(1).map_err(|_| Error::Capacity)?;
        if client.is_some() {
            self.clients.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    fn admitted(&mut self, job: Job, effect: Effect<'id>) {
        if let Some(client) = effect.client() {
            self.clients.insert(client.value());
        } else {
            self.expiring = true;
        }
        self.queue.push_back(Work { job, effect });
    }

    pub(super) fn receive(&mut self, result: Completion) -> Result<(), Error> {
        if self.ready.is_some()
            || !self
                .queue
                .front()
                .is_some_and(|work| &work.job == result.job())
        {
            return Err(Error::StaleGeneration);
        }
        self.ready = Some(result);
        Ok(())
    }

    pub(super) fn ready(&self) -> Option<(&Work<'id>, &Completion)> {
        self.queue.front().zip(self.ready.as_ref())
    }

    pub(super) fn finish(&mut self) -> Result<Work<'id>, Error> {
        self.ready.take().ok_or(Error::StaleGeneration)?;
        let work = self.queue.pop_front().ok_or(Error::StaleGeneration)?;
        if let Some(client) = work.effect.client() {
            self.clients.remove(&client.value());
        } else {
            self.expiring = false;
        }
        Ok(work)
    }

    pub(super) fn retire_all(&mut self) -> usize {
        let pending = self.queue.len();
        *self = Self::new(self.limit);
        pending
    }
}

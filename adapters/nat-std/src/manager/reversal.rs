//! Original NAT reversal process ownership and interface observer scheduling.
use super::{Bounds, Core, Error, Event, Failure, Fault, Manager, Provider, SocketAddress, Source};
use crate::{
    helpers::{self, Helper, Supervisor},
    settings::Helpers,
};
use gnunet_wire::official::nat::RawAddress;
use std::{
    net::SocketAddrV4,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

const FIRST_RETRY: Duration = Duration::from_millis(100);
const MAX_RETRY: Duration = Duration::from_secs(60);

#[cfg(all(test, unix))]
mod tests;

struct Interface {
    local: [u8; 4],
    helper: Option<Helper>,
    retry: Option<Instant>,
    backoff: Duration,
}

impl Interface {
    fn retry(&mut self) {
        self.retry = Instant::now().checked_add(self.backoff);
        self.backoff = (self.backoff * 2).min(MAX_RETRY);
    }
}

pub(super) struct ReversalWorkers {
    pub(super) supervisor: Supervisor,
    interfaces: Vec<Interface>,
    ran_before_jobs: bool,
}

pub(super) enum Turn {
    Native,
    BeforeJobs(u64),
    AfterJobs(u64),
}

impl ReversalWorkers {
    pub(super) fn new(settings: Helpers) -> Result<Self, helpers::Error> {
        Ok(Self {
            supervisor: Supervisor::new(settings.paths, settings.limits)?,
            interfaces: Vec::new(),
            ran_before_jobs: false,
        })
    }

    pub(super) fn pending(&self) -> usize {
        self.supervisor.pending()
    }

    pub(super) fn yielded_to_job(&mut self) {
        self.ran_before_jobs = false;
    }

    pub(super) fn include_deadlines(&self, include: &mut impl FnMut(Instant)) {
        for interface in &self.interfaces {
            if let Some(retry) = interface.retry {
                include(retry);
            }
        }
    }

    pub(super) fn replace_interfaces(&mut self, locals: &[[u8; 4]]) -> Result<(), Error> {
        for i in (0..self.interfaces.len()).rev() {
            if !locals.contains(&self.interfaces[i].local)
                && let Some(helper) = self.interfaces.swap_remove(i).helper
            {
                self.supervisor.stop(helper)?;
            }
        }
        for local in locals.iter().copied() {
            if !self.interfaces.iter().any(|i| i.local == local) {
                self.interfaces
                    .try_reserve(1)
                    .map_err(|_| Fault::Capacity)?;
                self.interfaces.push(Interface {
                    local,
                    helper: None,
                    retry: Some(Instant::now()),
                    backoff: FIRST_RETRY,
                });
            }
        }
        Ok(())
    }

    pub(super) fn try_start_observer(&mut self, observe: &mut impl FnMut(Event)) -> bool {
        let now = Instant::now();
        let Some(interface) = self.interfaces.iter_mut().find(|interface| {
            interface.helper.is_none() && interface.retry.is_some_and(|retry| now >= retry)
        }) else {
            return false;
        };
        match self.supervisor.start_server(interface.local) {
            Ok(helper) => {
                interface.helper = Some(helper);
                interface.retry = None;
            }
            Err(error) => {
                interface.retry();
                observe(Event::Failed {
                    job: 0,
                    source: None,
                    error: error.into(),
                });
            }
        }
        true
    }
}

impl Manager {
    pub(super) fn start_reversal(
        &mut self,
        source: Source,
        local: RawAddress<'_>,
        remote: RawAddress<'_>,
    ) -> Result<(), Failure> {
        let workers = self.reversal.as_mut().ok_or(Fault::Unsupported)?;
        let reversal = self.core.request_reversal(
            source,
            SocketAddress::from_wire(local.address())?,
            SocketAddress::from_wire(remote.address())?,
        )?;
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        workers
            .supervisor
            .start_client(reversal, bounds, &*self.clock)?;
        Ok(())
    }

    pub(super) fn poll_reversal(
        &mut self,
        cx: &mut Context<'_>,
        turn: Turn,
        observe: &mut impl FnMut(Event),
    ) -> bool {
        let Some(workers) = &mut self.reversal else {
            return false;
        };
        let event = match turn {
            Turn::Native => {
                let Some(event) = workers.supervisor.poll_native(cx) else {
                    return false;
                };
                event
            }
            Turn::BeforeJobs(_) if workers.ran_before_jobs => return false,
            Turn::BeforeJobs(now) | Turn::AfterJobs(now) => {
                let Poll::Ready(event) = workers.supervisor.poll(cx, Some(now)) else {
                    return false;
                };
                workers.ran_before_jobs = true;
                event
            }
        };
        if matches!(&event, helpers::Event::RetirementUnknown { .. }) {
            self.unresolved = self.unresolved.saturating_add(1);
        }
        observe(workers.handle_event(
            event,
            &mut self.core,
            self.interface_provider,
            self.stopping,
        ));
        true
    }
}

impl ReversalWorkers {
    fn handle_event(
        &mut self,
        event: helpers::Event,
        core: &mut Core,
        provider: Provider,
        stopping: bool,
    ) -> Event {
        match &event {
            helpers::Event::Observation {
                helper,
                local,
                remote,
                port,
            } => {
                let result = if self
                    .interfaces
                    .iter()
                    .any(|i| i.local == *local && i.helper == Some(*helper))
                {
                    core.reversal_observed(provider, *local, *remote, *port)
                } else {
                    Err(Fault::StaleGeneration)
                };
                // The child has consumed this line. Fanout commits atomically;
                // a later retry could deliver it to an unrelated registration.
                if let Err(error) = result {
                    return Event::ReversalDropped {
                        helper: *helper,
                        local: (*local).into(),
                        remote: SocketAddrV4::new((*remote).into(), *port),
                        error,
                    };
                }
            }
            helpers::Event::Exited { helper, .. }
            | helpers::Event::RetirementUnknown { helper, .. } => {
                if let Some(interface) = self
                    .interfaces
                    .iter_mut()
                    .find(|i| i.helper == Some(*helper))
                {
                    interface.helper = None;
                    if stopping {
                        interface.retry = None;
                    } else {
                        interface.retry();
                    }
                }
            }
            _ => {}
        }
        Event::Helper(event)
    }
}

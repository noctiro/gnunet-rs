//! Publish a complete native scan and retire only the work it invalidates.
use super::{Advertised, Bounds, Event, Failure, Fault, Kind, Manager, Provider, SocketAddress};
use crate::interfaces;
use std::net::Ipv4Addr;

fn mapping(kind: &Kind) -> Option<(Provider, Ipv4Addr)> {
    match kind {
        Kind::Discover {
            provider, internal, ..
        } => Some((*provider, *internal)),
        Kind::Add { intent, .. } | Kind::Refresh { intent, .. } => {
            Some((intent.provider, intent.internal))
        }
        _ => None,
    }
}

impl Manager {
    pub(super) fn scan(&mut self, observe: &mut impl FnMut(Event)) -> Result<(), Failure> {
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        let gate = self.gate(bounds)?;
        gate.check()?;
        let addresses = interfaces::snapshot(self.settings.interfaces)?;
        self.apply_interfaces(&addresses, gate.check()?, observe)
    }

    pub(super) fn apply_interfaces(
        &mut self,
        addresses: &[Advertised],
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        let mut locals = Vec::new();
        locals
            .try_reserve_exact(addresses.len())
            .map_err(|_| Fault::Capacity)?;
        locals.extend(addresses.iter().filter_map(|value| match value.address {
            SocketAddress::V4 { ip, .. } if value.address.is_private() => Some(ip),
            _ => None,
        }));
        locals.sort_unstable();
        locals.dedup();

        let targets = self
            .leases
            .iter()
            .map(|lease| (lease.intent.provider, lease.intent.internal))
            .chain(self.jobs.iter().filter_map(|job| mapping(&job.job.kind)));
        let mut withdrawn = Vec::new();
        for (provider, internal) in targets {
            if locals.binary_search(&internal.octets()).is_err() && !withdrawn.contains(&provider) {
                withdrawn.try_reserve(1).map_err(|_| Fault::Capacity)?;
                withdrawn.push(provider);
            }
        }

        // A rejected publication leaves both the prior address set and the
        // original workers intact. No worker is polled between commit and stop.
        self.core.publish_interface_snapshot(
            self.interface_provider,
            addresses,
            &withdrawn,
            now,
        )?;
        if !withdrawn.is_empty() {
            self.retire_work(
                |job| mapping(job).is_some_and(|(provider, _)| withdrawn.contains(&provider)),
                |lease| withdrawn.contains(&lease.intent.provider),
                observe,
            );
        }
        self.interfaces = Some(locals);
        #[cfg(feature = "reversal")]
        if let Some(reversal) = &mut self.reversal {
            reversal.replace_interfaces(self.interfaces.as_deref().unwrap_or_default())?;
        }

        for index in 0..self.clients.len() {
            let client = &self.clients[index];
            if client.next_mapping.is_some() {
                self.queue_mapping_discovery(client.source, observe)?;
            }
        }
        Ok(())
    }
}

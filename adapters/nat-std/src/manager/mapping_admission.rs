//! Admit IGD work only for IPv4 endpoints owned by the original registration.
use super::{
    Bounds, Event, Failure, Fault, Intent, Kind, Manager, Output, Protocol, ProviderKind,
    SocketAddress, Source, upnp,
};
use std::net::{Ipv4Addr, SocketAddrV4};

fn port_protocol(ip_protocol: u8) -> Option<Protocol> {
    match ip_protocol {
        6 => Some(Protocol::Tcp),
        17 => Some(Protocol::Udp),
        _ => None,
    }
}

fn mapping_binding(address: SocketAddress) -> Option<SocketAddrV4> {
    let SocketAddress::V4 { ip, port } = address else {
        return None;
    };
    (port != 0 && (address.is_unspecified() || address.is_private()))
        .then(|| SocketAddrV4::new(Ipv4Addr::from(ip), port))
}

pub(super) fn has_mapping_bindings(protocol: u8, addresses: &[SocketAddress]) -> bool {
    port_protocol(protocol).is_some()
        && addresses
            .iter()
            .any(|&address| mapping_binding(address).is_some())
}

impl Intent {
    fn targets(&self, internal: Ipv4Addr, port: u16, protocol: Protocol) -> bool {
        self.internal == internal && self.port == port && self.protocol == protocol
    }
}

impl Manager {
    pub(super) fn queue_mapping_discovery(
        &mut self,
        source: Source,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        let registration = self.core.registration(source)?.ok_or(Fault::NotReady)?;
        let Some(protocol) = port_protocol(registration.protocol) else {
            return Ok(());
        };
        let bindings = registration.bindings.len();
        let mut queue = |manager: &mut Self, target| {
            if let Err(error) = manager.start_discover(source, target, protocol) {
                observe(Event::Failed {
                    job: 0,
                    source: Some(source),
                    error,
                });
            }
        };

        for index in 0..bindings {
            let address = self
                .core
                .registration(source)?
                .ok_or(Fault::NotReady)?
                .bindings[index];
            let Some(binding) = mapping_binding(address) else {
                continue;
            };
            if binding.ip().is_unspecified() {
                for local in 0..self.interfaces.as_deref().unwrap_or_default().len() {
                    let ip = self.interfaces.as_deref().unwrap_or_default()[local].into();
                    queue(self, SocketAddrV4::new(ip, binding.port()));
                }
            } else if self
                .interfaces
                .as_ref()
                .is_none_or(|locals| locals.binary_search(&binding.ip().octets()).is_ok())
            {
                // An exact bind is usable with scanning disabled or before the
                // first complete scan. A later known absence blocks retries.
                queue(self, binding);
            }
        }
        Ok(())
    }

    fn start_discover(
        &mut self,
        source: Source,
        target: SocketAddrV4,
        protocol: Protocol,
    ) -> Result<(), Failure> {
        let (internal, port) = (*target.ip(), target.port());
        let targets = |intent: &Intent| intent.targets(internal, port, protocol);
        if self
            .leases
            .iter()
            .any(|lease| lease.intent.source == source && targets(&lease.intent))
            || self.jobs.iter().any(|job| match &job.job.kind {
                Kind::Discover {
                    source: s,
                    internal: i,
                    port: p,
                    protocol: t,
                    ..
                } => *s == source && *i == internal && *p == port && *t == protocol,
                Kind::Add { intent, .. } => intent.source == source && targets(intent),
                Kind::Delete { intent, .. } => targets(intent),
                _ => false,
            })
            || self
                .cleanup_queue
                .iter()
                .any(|cleanup| targets(&cleanup.intent))
        {
            return Ok(());
        }
        if self.leases.len()
            + self
                .jobs
                .iter()
                .filter(|j| matches!(j.job.kind, Kind::Discover { .. } | Kind::Add { .. }))
                .count()
            >= self.settings.mappings
        {
            return Err(Fault::WouldBlock.into());
        }
        let observations = upnp::ReadObservations::new(upnp::Limits::default())?;
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        let mut gate = self.gate(bounds)?;
        let provider = self.core.provider_started(ProviderKind::Mapping {
            source,
            protocol: protocol.number(),
            internal: SocketAddress::V4 {
                ip: internal.octets(),
                port,
            },
        })?;
        let resolver = self.resolver.clone();
        let progress = observations.clone();
        let future = Box::pin(async move {
            Ok(Output::Selected(Box::new(
                upnp::discover(&resolver, &mut gate, Some(internal), progress).await?,
            )))
        });
        match self.admit(
            Kind::Discover {
                source,
                provider,
                internal,
                port,
                protocol,
                observations,
            },
            bounds,
            future,
        ) {
            Ok(_) => Ok(()),
            Err(e) => {
                let now = self.clock.sample()?.now.as_micros();
                let _cleanup = self.core.provider_stopped(provider, now);
                Err(e)
            }
        }
    }
}

//! Private node composition for the ordinary GNS reactor.

use super::{
    Cause, Control, Dependencies, Prepared,
    control::stop_requested,
    run_prepared,
    settings::{Policy, platform_dns, resolv_conf_bytes},
};
use crate::{
    DnsPolicy,
    auxiliary::{NameserverLookup, dns},
    dependencies,
    expiry_checkpoint::Location,
};
pub use dns::DnsBootstrap;
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_config::Configuration;
use gnunet_native::{filesystem::Directory, os_bytes};
use gnunet_service_runtime::{
    BoundListeners, clock::RuntimeClock, local::qualify_private_endpoints, network::SocketPolicy,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Explicit IPC addresses of the original services owned by the same node.
#[derive(Debug)]
pub struct LocalEndpoints {
    /// NAMECACHE lookup and publication IPC.
    pub namecache: PathBuf,
    /// REVOCATION query IPC.
    pub revocation: PathBuf,
    /// DHT query IPC.
    pub dht: PathBuf,
    /// Ordinary DNS Resolver IPC.
    pub resolver: PathBuf,
}

impl LocalEndpoints {
    fn qualify(&self, bound: &BoundListeners) -> io::Result<Directory> {
        let mut owned = bound.unix_paths();
        let gns = owned
            .next()
            .filter(|_| bound.iter().len() == 1 && owned.next().is_none());
        let Some(gns) = gns else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "embedded GNS requires one owned local listener",
            ));
        };
        qualify_private_endpoints(
            [
                gns,
                &self.namecache,
                &self.revocation,
                &self.dht,
                &self.resolver,
            ]
            .into_iter(),
        )
    }

    fn resolver_configuration(&self) -> Result<LiveConfiguration, Cause> {
        let mut resolver = Configuration::default();
        let path = os_bytes::encode(self.resolver.as_os_str());
        resolver.set_value(b"resolver", b"UNIXPATH", Some(&path))?;
        Ok(LiveConfiguration::new(resolver))
    }

    pub(super) fn sources(self, clock: &Arc<dyn RuntimeClock>) -> dependencies::Sources {
        dependencies::Sources {
            namecache: EndpointSource::unix_with_clock(self.namecache, clock.clone()),
            revocation: EndpointSource::unix_with_clock(self.revocation, clock.clone()),
            dht: EndpointSource::unix_with_clock(self.dht, clock.clone()),
        }
    }
}

/// Managed durable expiry history under a node's qualified state namespace.
#[derive(Clone, Copy, Debug)]
pub struct ExpiryCheckpoint<'a> {
    /// Original node state namespace.
    pub root: &'a Path,
    /// Directory of the GNS checkpoint within the namespace.
    pub directory: &'a Path,
}

/// DNS authority used alongside the embedded node's original Resolver.
pub enum EmbeddedDns {
    /// Numeric upstreams are published by the same owner as datagram Resolver.
    Datagram(DnsBootstrap),
    /// Resolve nameserver hostnames through the node's system-backed Resolver.
    /// Direct DNS uses the host's native numeric bootstrap, as in standalone GNS.
    System,
}

/// Resources required to serve GNS on an application's reactor.
pub struct EmbeddedInputs<'a> {
    /// GNS resource policy and service settings; dependency addresses and paths
    /// are supplied separately.
    pub config: &'a Configuration,
    /// Original private GNS IPC listener, owned through retirement by the caller.
    pub bound: &'a BoundListeners,
    /// Same native clock used by the node's service IPC.
    pub clock: Arc<dyn RuntimeClock>,
    /// Private service endpoints ready for GNS use.
    pub endpoints: LocalEndpoints,
    /// Checkpoint namespace retained through GNS retirement.
    pub expiry: ExpiryCheckpoint<'a>,
    /// DNS authority selected by the embedding node.
    pub dns: EmbeddedDns,
    /// Protection and routing policy for every native GNS DNS socket.
    pub socket_policy: SocketPolicy,
}

/// Serve the normal GNS protocol with explicit local dependencies and DNS egress.
/// The caller starts the dependencies first and retains them until this service
/// retires. Embedded startup does not read standalone DNS or checkpoint paths,
/// and does not install host DNS interception.
///
/// # Errors
/// Returns a qualification, startup or reactor failure with retirement failures.
pub async fn run_embedded(
    input: EmbeddedInputs<'_>,
    control: &mut impl Control,
) -> Result<(), Cause> {
    if stop_requested(control.reports(), control).await? {
        return Ok(());
    }
    let EmbeddedInputs {
        config,
        bound,
        clock,
        endpoints,
        expiry,
        dns,
        socket_policy,
    } = input;
    let _ipc_directory = endpoints.qualify(bound)?;
    let policy = Policy::read(config)?;
    let resolver = endpoints.resolver_configuration()?;
    let dns_limits = dns::DnsLimits {
        servers: policy.core.servers,
        ..policy.dns
    };
    let (dns, nameserver_lookup) = if policy.core.dns == DnsPolicy::Allow {
        let (factory, lookup) = match dns {
            EmbeddedDns::Datagram(snapshots) => (
                dns::RecursiveDns::from_snapshots(
                    clock.clone(),
                    snapshots,
                    dns_limits,
                    socket_policy,
                )?,
                NameserverLookup::WireDns,
            ),
            EmbeddedDns::System => (
                platform_dns(
                    clock.clone(),
                    socket_policy,
                    dns_limits,
                    resolv_conf_bytes(config)?,
                )?,
                NameserverLookup::Resolver,
            ),
        };
        (factory.with_dnssec(dns::dnssec::Limits::default())?, lookup)
    } else {
        (
            dns::RecursiveDns::new(clock.clone(), &[], dns_limits, socket_policy)?,
            NameserverLookup::Resolver,
        )
    };
    run_prepared(
        Prepared {
            policy: &policy,
            bound,
            clock,
            resolver,
            dependencies: Dependencies::Private(endpoints),
            dns,
            nameserver_lookup,
            files_registry: None,
            expiry: Some(Location::Managed {
                root: expiry.root,
                directory: expiry.directory,
            }),
        },
        control,
    )
    .await
}

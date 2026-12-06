//! Validate host capabilities before publishing the native Resolver.
use super::{
    AcceptState, Datagrams, Error, FamilyProfile, Host, HostError, Idna, Limits, ListenerRound,
    Report, ServiceOptions, Sessions, ShutdownMode, UnixAccess, Upstream,
    clock::{ActivePorts, Ports},
};
#[cfg(feature = "system-dns")]
use super::{SystemDns, system};
use gnunet_resolver_service_core::{
    owner::{Buffers, Resolver},
    storage::Limits as CoreLimits,
};
use gnunet_service_runtime::network::SocketPolicy;

/// Caller-owned live and transactional storage for a fresh Resolver.
pub struct HostStorage<'a> {
    /// Original live backing storage.
    pub live: Buffers<'a>,
    /// Matching workspace used for atomic state changes.
    pub staging: Buffers<'a>,
    /// Portable limits for both buffers.
    pub limits: CoreLimits,
    /// Generation scope for this Resolver.
    pub epoch: u64,
}

/// IPC, time and resource policy fixed for this host's lifetime.
pub struct HostSettings {
    /// Native time and entropy ports.
    pub ports: Ports,
    /// Local wire address-family values.
    pub family: FamilyProfile,
    /// Limits for native I/O and DNS parsing.
    pub limits: Limits,
    /// TCP admission and service policy.
    pub service: ServiceOptions,
    /// Kernel Unix peer-credential policy.
    pub unix_access: UnixAccess,
}

/// The single upstream capability used by a Resolver host.
pub enum DnsBackend {
    /// Use the GNUnet datagram resolver.
    Datagram {
        /// Original upstream socket pool size.
        sockets: usize,
        /// Prepare each UDP socket before its first use.
        policy: SocketPolicy,
    },
    /// Delegate name lookup to the native system policy.
    #[cfg(feature = "system-dns")]
    System(SystemDns),
}

impl<'a, 'i, I: Idna, const R: usize, const N: usize, const S: usize> Host<'a, 'i, I, R, N, S> {
    /// Construct a native host with fresh matched storage and one DNS backend.
    /// Clock subscription is ready before the host can admit or drive work.
    pub fn new(
        storage: HostStorage<'a>,
        idna: &'i I,
        settings: HostSettings,
        backend: DnsBackend,
    ) -> Result<Self, HostError> {
        Self::new_reporting(storage, idna, settings, backend, |_, _| {})
    }

    pub(super) fn new_reporting(
        storage: HostStorage<'a>,
        idna: &'i I,
        settings: HostSettings,
        backend: DnsBackend,
        report_clock_failure: impl FnOnce(Report, Option<HostError>),
    ) -> Result<Self, HostError> {
        let HostSettings {
            ports,
            family,
            limits,
            service,
            unix_access,
        } = settings;
        if matches!(backend, DnsBackend::Datagram { .. }) && storage.live.questions.is_none() {
            return Err(Error::InvalidInput.into());
        }
        let sessions = Sessions::new(limits)?;
        let core = Resolver::new(storage.live, storage.limits, storage.epoch)?;
        let stage = core.make_scratch(storage.staging)?;
        let upstream = match backend {
            DnsBackend::Datagram { sockets, policy } => {
                Upstream::Datagram(Box::new(Datagrams::new(
                    sockets,
                    policy,
                    gnunet_dns::Limits {
                        maximum_packet_bytes: limits.maximum_dns_bytes,
                        maximum_queries: limits.maximum_dns_queries,
                        maximum_records: limits.maximum_dns_records,
                        ..gnunet_dns::Limits::DNS
                    },
                    limits.dns_arena_bytes,
                )?))
            }
            #[cfg(feature = "system-dns")]
            DnsBackend::System(provider) => Upstream::System {
                provider,
                queries: Box::new(system::Queries::new(R)?),
            },
        };
        let mut host = Self {
            core,
            stage,
            idna,
            ports: ActivePorts::prepare(ports),
            unix_access,
            profile: family,
            options: service,
            sessions,
            listener_round: ListenerRound::default(),
            upstream,
            report: Report::default(),
            accepting: true,
            accept_state: AcceptState::default(),
            stopped: false,
            io_first: true,
        };
        if let Err(error) = host.ports.subscribe() {
            let cleanup = host.shutdown(ShutdownMode::Immediate).err();
            report_clock_failure(host.report(), cleanup);
            return Err(error);
        }
        Ok(host)
    }
}

#[cfg(all(test, feature = "system-dns", any(target_os = "macos", windows)))]
mod tests {
    use super::*;
    use crate::{
        Limits, UtcSource,
        storage::{Geometry, Store},
        system_random_below,
    };
    use gnunet_idna::{Backend, NativeProfile, Workspace};

    #[test]
    fn system_backend_does_not_require_a_datagram_budget() -> Result<(), HostError> {
        let limits = Limits {
            maximum_dns_bytes: 0,
            ..Limits::default()
        };
        let settings = HostSettings {
            ports: Ports {
                epoch: tokio::time::Instant::now(),
                utc: UtcSource::Sample(|| Ok(gnunet_dns::AbsoluteTime::from_micros(0))),
                random_below: system_random_below,
            },
            family: crate::startup::native_family()?,
            limits,
            service: ServiceOptions::default(),
            unix_access: UnixAccess::default(),
        };
        let geometry = Geometry::default();
        let mut live = Store::new_system(geometry)?;
        let mut staging = Store::new_system(geometry)?;
        let mut idna = Workspace::new();
        let idna = Backend::new(
            &mut idna,
            gnunet_idna::Limits::GNUNET,
            NativeProfile::Libunistring1_5Unicode18_0,
        );
        let storage = HostStorage {
            live: live.buffers(),
            staging: staging.buffers(),
            limits: CoreLimits {
                max_name_bytes: 255,
                max_record_bytes: 65535,
                cname_hops: 4,
            },
            epoch: 1,
        };
        let host = Host::<_, 4>::new(
            storage,
            &idna,
            settings,
            DnsBackend::System(SystemDns::new()?),
        )?;
        assert_eq!(host.pending_stub_requests(), 0);
        Ok(())
    }
}

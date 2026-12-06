//! Public GNS SERVICE configuration and explicit Rust resource policies.
use super::Cause;
use crate::{
    DnsPolicy,
    auxiliary::{NameserverLookup, dns, registry, system},
    dependencies, refresh, server,
};
use gnunet_config::{Configuration, Environment};
use gnunet_service_runtime::{
    credentials::UnixAccess,
    network::SocketPolicy,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use gnunet_wire::official::MAX_MESSAGE_SIZE;
use std::{
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub(super) enum ExpiryLocation {
    Volatile,
    Direct(PathBuf),
    Managed(ManagedExpiryLocation),
}

pub(super) struct ManagedExpiryLocation {
    pub(super) root: PathBuf,
    pub(super) directory: PathBuf,
}

fn traverses_parent(path: &Path) -> bool {
    path.components().any(|part| part == Component::ParentDir)
}

fn expiry_location(
    c: &Configuration,
    environment: &impl Environment,
) -> Result<ExpiryLocation, Cause> {
    if c.get(b"gns-rust", b"EXPIRY_DIRECTORY").is_some() {
        let path = c
            .get_absolute_filename(b"gns-rust", b"EXPIRY_DIRECTORY", environment)
            .map_err(|error| {
                format!("[gns-rust] EXPIRY_DIRECTORY must resolve to an absolute path: {error}")
            })?;
        if path.file_name().is_none() || traverses_parent(&path) {
            return Err(
                "[gns-rust] EXPIRY_DIRECTORY must name a directory without parent traversal".into(),
            );
        }
        return Ok(ExpiryLocation::Direct(path));
    }
    if c.get(b"paths", b"GNUNET_DATA_HOME").is_none()
        && environment.variable(b"GNUNET_DATA_HOME").is_none()
    {
        return Ok(ExpiryLocation::Volatile);
    }
    let data_home = c
        .expand_absolute_filename(b"${GNUNET_DATA_HOME}", environment)
        .map_err(|error| {
            format!("GNUNET_DATA_HOME must resolve to an absolute path for GNS: {error}")
        })?;
    if traverses_parent(&data_home) {
        return Err("GNUNET_DATA_HOME cannot traverse a parent directory for GNS".into());
    }
    let directory = data_home.join("gns").join("expiry-rust-v1");
    let root = c
        .expand_absolute_filename(b"${GNUNET_HOME}", environment)
        .ok()
        .filter(|home| !traverses_parent(home) && data_home.starts_with(home))
        .unwrap_or(data_home);
    Ok(ExpiryLocation::Managed(ManagedExpiryLocation {
        root,
        directory,
    }))
}

fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    c.get_optional_number(b"gns-rust", key)?
        .map(usize::try_from)
        .transpose()
        .map(|v| v.unwrap_or(default))
        .map_err(Into::into)
}
fn size(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Cause> {
    c.get_optional_size(b"gns-rust", key)?
        .map(usize::try_from)
        .transpose()
        .map(|v| v.unwrap_or(default))
        .map_err(Into::into)
}
fn micros(c: &Configuration, key: &[u8], default: u64) -> Result<u64, Cause> {
    let v = c.get_optional_time(b"gns-rust", key)?.unwrap_or(default);
    if v == 0
        || v == u64::MAX
        || std::time::Instant::now()
            .checked_add(Duration::from_micros(v))
            .is_none()
    {
        return Err("GNS request/cleanup time bounds must be finite and nonzero".into());
    }
    Ok(v)
}
/// Checked resource, storage and native dependency policy of a GNS service.
pub struct Settings<'config> {
    pub(super) configuration: &'config Configuration,
    pub(super) policy: Policy,
    pub(super) interception: Option<crate::interceptor::Limits>,
    pub(super) expiry: ExpiryLocation,
    resolv_conf: Option<PathBuf>,
    resolv_conf_bytes: usize,
    pub(super) protocols: Option<PathBuf>,
    pub(super) services: Option<PathBuf>,
}

pub(super) struct Policy {
    pub(super) access: UnixAccess,
    pub(super) options: ServiceOptions,
    pub(super) core: crate::Limits,
    pub(super) frontend: server::Limits,
    pub(super) dependency_limits: dependencies::Limits,
    pub(super) refresh: refresh::Limits,
    pub(super) system: system::Limits,
    pub(super) dns: dns::DnsLimits,
    pub(super) registry: registry::Limits,
    pub(super) resolver: gnunet_resolver_broker::Limits,
    pub(super) shutdown_grace: Duration,
}

impl<'config> Settings<'config> {
    /// Resolve GNS policy and deployment paths against the specified environment.
    ///
    /// # Errors
    /// Returns an error for invalid settings or unresolved configured paths.
    pub fn read(c: &'config Configuration, environment: &impl Environment) -> Result<Self, Cause> {
        let policy = Policy::read(c)?;
        let interception = interception(c, &policy)?;
        let path = |key: &[u8]| -> Result<Option<PathBuf>, Cause> {
            c.get(b"gns-rust", key)
                .map(|_| c.get_filename(b"gns-rust", key, environment))
                .transpose()
                .map_err(Into::into)
        };
        Ok(Self {
            configuration: c,
            policy,
            interception,
            expiry: expiry_location(c, environment)?,
            resolv_conf: path(b"RESOLV_CONF")?,
            resolv_conf_bytes: resolv_conf_bytes(c)?,
            protocols: path(b"PROTOCOLS_FILE")?,
            services: path(b"SERVICES_FILE")?,
        })
    }
}

impl Policy {
    pub(super) fn read(c: &Configuration) -> Result<Self, Cause> {
        let mut core = crate::Limits::default();
        // Explicit Rust capability policy, not an official wire/config key.
        core.dns = c
            .get_optional_yesno(b"gns-rust", b"DNS")?
            .map(crate::DnsPolicy::from)
            .unwrap_or(core.dns);
        core.cache = !c
            .get_optional_yesno(b"namecache", b"DISABLE")?
            .unwrap_or(false);
        core.queries = number(c, b"MAX_QUERIES", core.queries)?;
        core.steps = u32::try_from(number(c, b"MAX_STEPS", core.steps as usize)?)?;
        core.records = number(c, b"MAX_RECORDS", core.records)?;
        core.record_bytes = size(c, b"MAX_RECORD_BYTES", core.record_bytes)?;
        core.frames = number(c, b"MAX_RECURSION_FRAMES", core.frames)?;
        core.servers = number(c, b"MAX_SERVERS", core.servers)?;
        core.validate()?;
        if !(1..=64).contains(&core.queries)
            || core.record_bytes < 16
            || !(1..=128).contains(&core.frames)
            || !(1..=256).contains(&core.servers)
        {
            return Err("GNS Rust query/record/recursion resource policy is out of bounds".into());
        }
        let fd = server::Limits::default();
        let frontend = server::Limits {
            peers: number(c, b"MAX_CLIENTS", fd.peers)?,
            calls: number(
                c,
                b"MAX_CLIENT_CALLS",
                core.queries.checked_mul(2).ok_or("GNS calls overflow")?,
            )?,
            per_peer: number(c, b"MAX_CALLS_PER_CLIENT", fd.per_peer)?,
            output: gnunet_service_runtime::framing::Budget {
                frames: number(c, b"MAX_CLIENT_OUTPUT_FRAMES", fd.output.frames)?,
                bytes: size(c, b"MAX_CLIENT_OUTPUT_BYTES", fd.output.bytes)?,
            },
            io_chunk_bytes: size(c, b"IO_SLICE_BYTES", fd.io_chunk_bytes)?,
            query_timeout: gnunet_types::Duration(micros(c, b"QUERY_TIMEOUT", fd.query_timeout.0)?),
            input_timeout: Duration::from_micros(micros(c, b"INPUT_TIMEOUT", 15_000_000)?),
        };
        if !(1..=1024).contains(&frontend.peers)
            || !(1..=4096).contains(&frontend.calls)
            || !(1..=64).contains(&frontend.per_peer)
            || frontend.per_peer > frontend.calls
            || !(1..=256).contains(&frontend.output.frames)
            || !(MAX_MESSAGE_SIZE..=16 * 1024 * 1024).contains(&frontend.output.bytes)
            || !(1..=MAX_MESSAGE_SIZE).contains(&frontend.io_chunk_bytes)
        {
            return Err("GNS IPC resource policy is out of bounds".into());
        }
        let defaults = refresh::Limits::default();
        let jobs = if core.cache {
            number(c, b"MAX_REFRESHES", defaults.jobs)?
        } else {
            0
        };
        if jobs > 64 {
            return Err("GNS background refresh capacity exceeds64".into());
        }
        let refresh = if jobs == 0 {
            refresh::Limits {
                jobs: 0,
                bytes: 0,
                ..defaults
            }
        } else {
            let bytes = size(c, b"REFRESH_BYTES", defaults.bytes)?;
            if bytes == 0 || bytes > 8 * 1024 * 1024 {
                return Err("GNS background refresh byte budget is out of bounds".into());
            }
            refresh::Limits {
                jobs,
                bytes,
                timeout: gnunet_types::Duration(micros(c, b"REFRESH_TIMEOUT", defaults.timeout.0)?),
            }
        };
        let capacity = core
            .queries
            .checked_add(refresh.jobs)
            .ok_or("GNS native operation capacity overflow")?;
        let mut dependency_limits = dependencies::Limits {
            operations: capacity,
            ..Default::default()
        };
        dependency_limits.namecache.operations =
            dependency_limits.namecache.operations.max(capacity);
        dependency_limits.dht.protocol.gets = dependency_limits.dht.protocol.gets.max(capacity);
        let dns_defaults = dns::DnsLimits::default();
        let dns = dns::DnsLimits {
            operations: core.queries,
            records: core.records,
            exchanges: u32::try_from(number(
                c,
                b"DNS_EXCHANGES",
                dns_defaults.exchanges as usize,
            )?)?,
            timeout_micros: micros(c, b"DNS_EXCHANGE_TIMEOUT", dns_defaults.timeout_micros)?,
            ..dns_defaults
        };
        let rd = gnunet_resolver_broker::Limits::default();
        let resolver = gnunet_resolver_broker::Limits {
            max_frame_bytes: size(c, b"RESOLVER_FRAME_BYTES", rd.max_frame_bytes)?,
            io_chunk_bytes: size(c, b"RESOLVER_IO_SLICE_BYTES", rd.io_chunk_bytes)?,
            max_queued_frames: number(
                c,
                b"RESOLVER_OUTPUT_FRAMES",
                core.queries.max(rd.max_queued_frames) + 1,
            )?,
        };
        let yes = |key: &[u8], default: bool| -> Result<bool, Cause> {
            Ok(c.get_optional_yesno(b"gns", key)?.unwrap_or(default))
        };
        Ok(Self {
            access: UnixAccess {
                match_uid: yes(b"UNIX_MATCH_UID", false)?,
                match_gid: yes(b"UNIX_MATCH_GID", cfg!(unix))?,
            },
            options: service_options(c, b"gns", ShutdownMode::Immediate)?,
            core,
            frontend,
            dependency_limits,
            refresh,
            dns,
            resolver,
            system: system::Limits {
                operations: core.queries,
                records: core.records,
                bytes: core.record_bytes,
                lifetime: gnunet_types::Duration(micros(
                    c,
                    b"SYSTEM_ADDRESS_LIFETIME",
                    60_000_000,
                )?),
            },
            registry: registry::Limits::default(),
            shutdown_grace: Duration::from_micros(micros(c, b"SHUTDOWN_GRACE", 10_000_000)?),
        })
    }
}

fn interception(
    config: &Configuration,
    policy: &Policy,
) -> Result<Option<crate::interceptor::Limits>, Cause> {
    if !config
        .get_optional_yesno(b"gns", b"INTERCEPT_DNS")?
        .unwrap_or(false)
    {
        return Ok(None);
    }
    let defaults = crate::interceptor::Limits::default();
    let arena_bytes = size(config, b"INTERCEPT_ARENA_BYTES", defaults.arena_bytes)?;
    let work = number(config, b"INTERCEPT_WORK", defaults.work)?;
    if !(512..=16 * 1024 * 1024).contains(&arena_bytes) || !(1..=64 * 1024 * 1024).contains(&work) {
        return Err("GNS DNS interception resource policy is out of bounds".into());
    }
    let limits = crate::interceptor::Limits {
        requests: number(config, b"MAX_INTERCEPT_REQUESTS", policy.core.queries)?,
        packet_bytes: size(config, b"INTERCEPT_PACKET_BYTES", defaults.packet_bytes)?,
        records: policy.core.records,
        record_bytes: policy.core.record_bytes,
        arena_bytes,
        work,
        source_bytes: size(config, b"INTERCEPT_SOURCE_BYTES", defaults.source_bytes)?,
        timeout: Duration::from_micros(policy.frontend.query_timeout.0),
        input_timeout: policy.frontend.input_timeout,
        ..defaults
    };
    limits.validate()?;
    Ok(Some(limits))
}

impl Settings<'_> {
    /// Credential checks for the original accepted local connections.
    #[must_use]
    pub const fn access(&self) -> UnixAccess {
        self.policy.access
    }

    pub(super) fn dns(
        &self,
        clock: std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
        socket_policy: SocketPolicy,
    ) -> Result<(dns::RecursiveDns, NameserverLookup), dns::Error> {
        let limits = self.policy.dns;
        if self.policy.core.dns != DnsPolicy::Allow {
            return Ok((
                dns::RecursiveDns::new(clock, &[], limits, socket_policy)?,
                NameserverLookup::Resolver,
            ));
        }
        let (factory, nameservers) = if let Some(path) = &self.resolv_conf {
            (
                dns::RecursiveDns::from_resolv_conf(
                    clock,
                    path,
                    self.resolv_conf_bytes,
                    limits,
                    socket_policy,
                )?,
                NameserverLookup::WireDns,
            )
        } else {
            (
                platform_dns(clock, socket_policy, limits, self.resolv_conf_bytes)?,
                NameserverLookup::Resolver,
            )
        };
        Ok((
            factory.with_dnssec(dns::dnssec::Limits::default())?,
            nameservers,
        ))
    }
}

pub(super) fn resolv_conf_bytes(config: &Configuration) -> Result<usize, Cause> {
    size(config, b"RESOLV_CONF_BYTES", 65536)
}

pub(super) fn platform_dns(
    clock: std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    socket_policy: SocketPolicy,
    limits: dns::DnsLimits,
    file_bytes: usize,
) -> Result<dns::RecursiveDns, dns::Error> {
    #[cfg(unix)]
    return dns::RecursiveDns::from_resolv_conf(
        clock,
        std::path::Path::new("/etc/resolv.conf"),
        file_bytes,
        limits,
        socket_policy,
    );
    #[cfg(windows)]
    {
        let _file_bytes = file_bytes;
        dns::RecursiveDns::from_native(clock, limits, socket_policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[derive(Default)]
    struct Homes {
        data: Option<Vec<u8>>,
        home: Option<Vec<u8>>,
    }

    impl Environment for Homes {
        fn variable(&self, name: &[u8]) -> Option<Vec<u8>> {
            match name {
                b"GNUNET_DATA_HOME" => self.data.clone(),
                b"GNUNET_HOME" => self.home.clone(),
                _ => None,
            }
        }

        fn current_dir(&self) -> io::Result<PathBuf> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    fn path_bytes(path: &Path) -> Result<Vec<u8>, Cause> {
        path.to_str()
            .map(|value| value.as_bytes().to_vec())
            .ok_or_else(|| "non-Unicode temporary path".into())
    }

    fn managed(config: &Configuration, env: &Homes) -> Result<ManagedExpiryLocation, Cause> {
        match expiry_location(config, env)? {
            ExpiryLocation::Managed(location) => Ok(location),
            _ => Err("expected a managed GNS expiry location".into()),
        }
    }

    #[test]
    fn configuration_cannot_admit_more_records_than_the_resolver() -> Result<(), Cause> {
        let env = Homes::default();
        let mut config = Configuration::default();
        let highest = crate::Limits::default().records;
        for (records, ok) in [(highest, true), (highest + 1, false)] {
            config.set_value(
                b"gns-rust",
                b"MAX_RECORDS",
                Some(records.to_string().as_bytes()),
            )?;
            assert_eq!(
                Settings::read(&config, &env).is_ok(),
                ok,
                "{records} records"
            );
        }
        Ok(())
    }

    #[test]
    fn checkpoint_uses_configured_data_home_or_explicit_absolute_override() -> Result<(), Cause> {
        let mut config = Configuration::default();
        let base = std::env::temp_dir();
        assert!(matches!(
            expiry_location(&config, &Homes::default())?,
            ExpiryLocation::Volatile
        ));

        let env_home = base.join("gns-expiry-env");
        let env = Homes {
            data: Some(path_bytes(&env_home)?),
            home: None,
        };
        let location = managed(&config, &env)?;
        assert_eq!(location.root, env_home);
        assert_eq!(
            location.directory,
            env_home.join("gns").join("expiry-rust-v1")
        );

        let configured_home = base.join("gns-expiry-config");
        config.set_value(
            b"paths",
            b"GNUNET_DATA_HOME",
            Some(&path_bytes(&configured_home)?),
        )?;
        config.set_value(
            b"gns-rust",
            b"EXPIRY_DIRECTORY",
            Some(b"${GNUNET_DATA_HOME}/custom"),
        )?;
        assert!(matches!(
            expiry_location(&config, &env)?,
            ExpiryLocation::Direct(path) if path == configured_home.join("custom")
        ));

        config.set_value(b"gns-rust", b"EXPIRY_DIRECTORY", Some(b"relative"))?;
        assert!(expiry_location(&config, &env).is_err());
        config.set_value(
            b"gns-rust",
            b"EXPIRY_DIRECTORY",
            Some(b"${GNUNET_DATA_HOME}/../custom"),
        )?;
        assert!(expiry_location(&config, &env).is_err());
        Ok(())
    }

    #[test]
    fn managed_checkpoint_root_is_independent_of_directory_existence() -> Result<(), Cause> {
        let config = Configuration::default();
        let scratch = std::env::temp_dir().canonicalize()?;
        let home = scratch.join(format!("gnunet-expiry-uncreated-{}", std::process::id()));
        let data_home = home.join("gns-expiry-share").join("gns-expiry-data");
        let mut env = Homes {
            data: Some(path_bytes(&data_home)?),
            home: Some(path_bytes(&home)?),
        };
        let directory = data_home.join("gns").join("expiry-rust-v1");

        let location = managed(&config, &env)?;
        assert_eq!(location.root, home);
        assert_eq!(location.directory, directory);

        env.home = Some(path_bytes(&scratch)?);
        assert_eq!(managed(&config, &env)?.root, scratch);
        env.home = Some(path_bytes(&scratch.join("other-home"))?);
        let location = managed(&config, &env)?;
        assert_eq!(location.root, data_home);
        assert_eq!(location.directory, directory);
        Ok(())
    }
}

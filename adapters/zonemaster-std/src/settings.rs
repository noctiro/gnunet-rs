//! Official zonemaster settings plus explicit Rust resource ceilings.
use crate::{Failure, nonce, owner, service};
use gnunet_config::{Configuration, Environment, ProcessEnvironment};
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
};
use gnunet_zonemaster::schedule;
use std::time::Duration;
/// Actual complete process resource/configuration policy.
pub struct Settings {
    /// Actual bounded publication scheduler.
    pub core: schedule::Limits,
    /// Actual native/worker/stream bounds.
    pub owner: owner::Limits,
    /// Shared durable expiration namespace; the worker performs actual IO.
    pub nonce: nonce::Config,
    /// Empty-handler SERVICE client bounds.
    pub service: service::Limits,
    /// Shared official listener/ACL/lifetime policy.
    pub options: ServiceOptions,
    /// Actual Unix kernel-credential checks.
    pub unix: UnixAccess,
    /// Actual configured NAMECACHE disable switch.
    pub cache_enabled: bool,
    /// Same process Resolver budget.
    pub resolver: gnunet_resolver_broker::Limits,
    /// Independent final statistics/CPU cleanup bound.
    pub grace: Duration,
}
fn number(c: &Configuration, section: &[u8], key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(section, key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn time(
    c: &Configuration,
    section: &[u8],
    key: &[u8],
    default: Duration,
) -> Result<Duration, Failure> {
    let d = c
        .get_optional_time(section, key)?
        .map_or(default, Duration::from_micros);
    if d.is_zero()
        || d.as_micros() >= u128::from(u64::MAX)
        || tokio::time::Instant::now().checked_add(d).is_none()
    {
        return Err("zonemaster requires finite nonzero time policy".into());
    }
    Ok(d)
}
fn flag(c: &Configuration, section: &[u8], key: &[u8], default: bool) -> Result<bool, Failure> {
    Ok(c.get_optional_yesno(section, key)?.unwrap_or(default))
}

fn nonce_config(
    c: &Configuration,
    environment: &impl Environment,
    section: &[u8],
    maximum_keys: usize,
) -> Result<nonce::Config, Failure> {
    if c.get(section, b"NONCE_DIRECTORY").is_some() {
        let directory = c.get_absolute_filename(section, b"NONCE_DIRECTORY", environment)?;
        return Ok(nonce::Config::new(directory, maximum_keys)?);
    }

    let data_home = c
        .expand_absolute_filename(b"${GNUNET_DATA_HOME}", environment)
        .map_err(|error| {
            format!(
                "set [zonemaster-rust] NONCE_DIRECTORY or an absolute GNUNET_DATA_HOME: {error}"
            )
        })?;
    let directory = data_home.join("gns-publication-rust-v1");
    let root = c
        .expand_absolute_filename(b"${GNUNET_HOME}", environment)
        .ok()
        .filter(|home| nonce::absolute_without_parent(home) && data_home.starts_with(home))
        .unwrap_or(data_home);
    Ok(nonce::Config::managed(root, directory, maximum_keys)?)
}

impl Settings {
    /// Read only actual official settings and explicit Rust budgets. This
    /// touches no key/store, listener, crypto worker, helper or route.
    pub fn read(c: &Configuration) -> Result<Self, Failure> {
        let mut core = schedule::Limits::default();
        let mut owner = owner::Limits::default();
        let mut service = service::Limits::default();
        let resources = b"zonemaster-rust";
        let nonce = nonce_config(
            c,
            &ProcessEnvironment,
            resources,
            number(c, resources, b"MAX_NONCE_KEYS", 65536)?,
        )?;
        core.jobs = number(c, resources, b"MAX_JOBS", core.jobs)?;
        core.labels = number(c, resources, b"MAX_FENCE_LABELS", core.labels)?;
        core.bytes = number(c, resources, b"PAYLOAD_BYTES", core.bytes)?;
        core.window = u64::try_from(
            time(
                c,
                b"zonemaster",
                b"ZONE_PUBLISH_TIME_WINDOW",
                Duration::from_micros(core.window),
            )?
            .as_micros(),
        )?;
        core.job_timeout = u64::try_from(
            time(
                c,
                resources,
                b"JOB_TIMEOUT",
                Duration::from_micros(core.job_timeout),
            )?
            .as_micros(),
        )?;
        owner.workers = number(c, b"zonemaster", b"WORKER_COUNT", 4)?;
        owner.worker_queue = number(c, resources, b"WORKER_QUEUE", core.jobs)?;
        owner.publications =
            number(c, b"zonemaster", b"MAX_PARALLEL_BACKGROUND_QUERIES", 1000)?.max(1);
        owner.source_lifetime = time(c, resources, b"SOURCE_LIFETIME", owner.source_lifetime)?;
        owner.control_timeout = time(c, resources, b"CONTROL_TIMEOUT", owner.control_timeout)?;
        owner.retry = time(c, resources, b"CAPACITY_RETRY", owner.retry)?;
        owner.material.records = number(c, resources, b"MAX_RECORDS", owner.material.records)?;
        owner.namestore.records = owner.material.records;
        owner.cache.operations = owner.publications.min(core.jobs).max(1);
        owner.cache.block_bytes = gnunet_wire::official::namecache::MAX_WIRE_BLOCK_BYTES;
        service.clients = number(c, resources, b"MAX_CLIENTS", service.clients)?;
        service.idle = time(c, resources, b"CLIENT_IDLE_TIMEOUT", service.idle)?;
        service.partial = time(c, resources, b"CLIENT_PARTIAL_TIMEOUT", service.partial)?;
        let options =
            gnunet_service_runtime::service_options(c, b"zonemaster", ShutdownMode::Immediate)?;
        let unix = UnixAccess {
            match_uid: flag(c, b"zonemaster", b"UNIX_MATCH_UID", false)?,
            match_gid: flag(c, b"zonemaster", b"UNIX_MATCH_GID", false)?,
        };
        Ok(Self {
            core,
            owner,
            nonce,
            service,
            options,
            unix,
            cache_enabled: !flag(c, b"namecache", b"DISABLE", false)?,
            resolver: Default::default(),
            grace: time(c, resources, b"SHUTDOWN_GRACE", Duration::from_secs(10))?,
        })
    }
}

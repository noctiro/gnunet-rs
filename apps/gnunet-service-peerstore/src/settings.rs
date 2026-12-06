//! Exact original PEERSTORE resource/configuration policy; no command-line storage override.
use crate::Failure;
use gnunet_config::{Configuration, ProcessEnvironment, ProjectData};
use gnunet_peerstore as core;
use gnunet_peerstore_host::{backend, server};
use gnunet_service_runtime::{
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
pub(crate) fn configuration(selected: Option<&Path>) -> Result<Configuration, Failure> {
    let project = Arc::new(ProjectData::default());
    let mut cfg = Configuration::create(project.clone(), Default::default())?;
    let discovered = gnunet_config::default_filename(&project)?;
    let path = selected
        .map(Path::to_path_buf)
        .or_else(|| discovered.filter(|p| p.is_file()));
    cfg.load(path.as_deref())?;
    Ok(cfg)
}
fn number(c: &Configuration, key: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(b"peerstore-rust", key)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn size(c: &Configuration, key: &[u8], default: u64) -> Result<u64, Failure> {
    Ok(c.get_optional_size(b"peerstore-rust", key)?
        .unwrap_or(default))
}
fn yes(c: &Configuration, key: &[u8]) -> Result<bool, Failure> {
    Ok(c.get_optional_yesno(b"peerstore", key)?.unwrap_or(false))
}
pub(crate) struct Settings {
    pub(crate) location: backend::Location,
    pub(crate) backend: backend::Limits,
    pub(crate) native: server::Limits,
    pub(crate) core: core::Limits,
    pub(crate) operations: usize,
    pub(crate) filter_bytes: usize,
    pub(crate) worker: usize,
    pub(crate) access: UnixAccess,
    pub(crate) options: ServiceOptions,
    pub(crate) hellos: Option<gnunet_peerstore_host::bootstrap::Directory>,
    pub(crate) shutdown_grace: Duration,
}
impl Settings {
    pub(crate) fn read(c: &Configuration) -> Result<Self, Failure> {
        let (location, backend) = storage(c)?;
        let n = server::Limits::default();
        let clients = number(c, b"MAX_CLIENTS", n.clients)?;
        let interval = c
            .get_optional_time(b"peerstore-rust", b"MAINTENANCE_INTERVAL")?
            .unwrap_or(gnunet_peerstore_host::DEFAULT_MAINTENANCE_MICROS);
        if interval == 0 || interval == u64::MAX {
            return Err("maintenance interval must be finite and nonzero".into());
        }
        let native = server::Limits {
            clients,
            io_slice_bytes: number(c, b"IO_SLICE_BYTES", n.io_slice_bytes)?,
            maintenance_interval: Duration::from_micros(interval),
        };
        let defaults = core::Limits::default();
        let core = core::Limits {
            record_bytes: number(c, b"MAX_RECORD_BYTES", defaults.record_bytes)?,
            monitor_queue: core::MonitorQueueLimits {
                records: number(c, b"MONITOR_QUEUE_RECORDS", defaults.monitor_queue.records)?,
                bytes: number(c, b"MONITOR_QUEUE_BYTES", defaults.monitor_queue.bytes)?,
            },
        };
        let operations = number(c, b"MAX_OPERATIONS", 64)?;
        let filter_bytes = number(c, b"FILTER_BYTES", 1024)?;
        let worker = number(
            c,
            b"WORKER_QUEUE",
            clients.checked_add(1).ok_or("worker bound overflow")?,
        )?;
        if clients == 0
            || clients > 1024
            || operations == 0
            || operations > 4096
            || filter_bytes == 0
            || filter_bytes > 65535
            || !(60..=65535).contains(&core.record_bytes)
            || worker < clients + 1
            || worker > 4096
        {
            return Err("invalid explicit peerstore resource bounds".into());
        }
        let grace = c
            .get_optional_time(b"peerstore-rust", b"SHUTDOWN_GRACE")?
            .unwrap_or(10_000_000);
        if grace == 0
            || grace == u64::MAX
            || std::time::Instant::now()
                .checked_add(Duration::from_micros(grace))
                .is_none()
        {
            return Err("SHUTDOWN_GRACE must be finite, nonzero and representable".into());
        }
        let hellos = gnunet_peerstore_host::bootstrap::Directory::configured(c)?;
        Ok(Self {
            location,
            backend,
            native,
            core,
            operations,
            filter_bytes,
            worker,
            access: UnixAccess {
                match_uid: yes(c, b"UNIX_MATCH_UID")?,
                match_gid: yes(c, b"UNIX_MATCH_GID")?,
            },
            options: service_options(c, b"peerstore", ShutdownMode::Soft)?,
            hellos,
            shutdown_grace: Duration::from_micros(grace),
        })
    }
}

fn storage(c: &Configuration) -> Result<(backend::Location, backend::Limits), Failure> {
    use backend::Location;
    let location = match c.get(b"peerstore", b"DATABASE").unwrap_or(b"rust") {
        name if name.eq_ignore_ascii_case(b"rust") => Location::Wal(storage_path(
            c,
            b"peerstore-rust",
            b"DIRECTORY",
            b"${GNUNET_DATA_HOME}/peerstore/rust",
        )?),
        name if name.eq_ignore_ascii_case(b"sqlite") => Location::Sqlite(storage_path(
            c,
            b"peerstore-sqlite",
            b"FILENAME",
            b"${GNUNET_DATA_HOME}/peerstore/sqlite.db",
        )?),
        _ => return Err("unsupported [peerstore] DATABASE selector".into()),
    };
    let defaults = backend::Limits::default();
    let (wal_bytes, checkpoint_bytes) = if matches!(&location, Location::Wal(_)) {
        (
            size(c, b"MAX_WAL_BYTES", defaults.wal_bytes)?,
            size(c, b"CHECKPOINT_BYTES", defaults.checkpoint_bytes)?,
        )
    } else {
        (defaults.wal_bytes, defaults.checkpoint_bytes)
    };
    let limits = backend::Limits {
        records: number(c, b"MAX_RECORDS", defaults.records)?,
        live_bytes: usize::try_from(size(c, b"MAX_LIVE_BYTES", defaults.live_bytes as u64)?)?,
        wal_bytes,
        checkpoint_bytes,
    };
    Ok((location, limits))
}

fn storage_path(
    config: &Configuration,
    section: &[u8],
    key: &[u8],
    default: &[u8],
) -> Result<PathBuf, Failure> {
    if config.get(section, key).is_some() {
        return Ok(config.get_filename(section, key, &ProcessEnvironment)?);
    }
    let expanded = config.expand_dollar(default, &ProcessEnvironment)?;
    if expanded == default {
        return Err("set PEERSTORE storage path or GNUNET_DATA_HOME".into());
    }
    Ok(config.expand_filename(&expanded, &ProcessEnvironment)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_selects_only_the_official_path_and_live_limits() -> Result<(), Failure> {
        let mut config = Configuration::default();
        let home = std::env::temp_dir().join("peerstore-config");
        let home_text = home.to_str().ok_or("non-Unicode temporary directory")?;
        config.set_value(b"paths", b"GNUNET_DATA_HOME", Some(home_text.as_bytes()))?;
        config.set_value(b"peerstore", b"DATABASE", Some(b"SQLite"))?;
        config.set_value(b"peerstore-rust", b"MAX_WAL_BYTES", Some(b"invalid size"))?;
        config.set_number(b"peerstore-rust", b"MAX_RECORDS", 13)?;
        let (location, limits) = storage(&config)?;
        assert!(matches!(
            location,
            backend::Location::Sqlite(path) if path == home.join("peerstore/sqlite.db")
        ));
        assert_eq!(limits.records, 13);
        config.set_value(
            b"peerstore-sqlite",
            b"FILENAME",
            Some(b"$GNUNET_DATA_HOME/custom/peers.db"),
        )?;
        assert_eq!(storage(&config)?.0.path(), home.join("custom/peers.db"));
        config.set_value(b"peerstore", b"DATABASE", Some(b"unknown"))?;
        assert!(storage(&config).is_err());
        Ok(())
    }
}

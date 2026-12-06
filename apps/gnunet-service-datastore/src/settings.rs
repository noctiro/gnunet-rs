//! Checked DATASTORE service and storage configuration.
use gnunet_config::{Configuration, ProcessEnvironment, ProjectData};
use gnunet_datastore::Config;
use gnunet_datastore_host::{
    backend,
    server::{Limits, UnixAccess},
};
use gnunet_service_runtime::{
    service::{ServiceOptions, ShutdownMode},
    service_options,
};
use std::{
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
pub(crate) fn configuration(selected: Option<&Path>) -> Result<Configuration, Box<dyn Error>> {
    let project = Arc::new(ProjectData::default());
    let mut config = Configuration::create(project.clone(), Default::default())?;
    let path = match selected {
        Some(path) => Some(path.to_path_buf()),
        None => gnunet_config::default_filename(&project)?.filter(|path| path.is_file()),
    };
    config.load(path.as_deref())?;
    Ok(config)
}
fn number(config: &Configuration, key: &[u8], default: usize) -> Result<usize, Box<dyn Error>> {
    config
        .get_optional_number(b"datastore-rust", key)?
        .map(usize::try_from)
        .transpose()
        .map(|value| value.unwrap_or(default))
        .map_err(Into::into)
}

fn size(config: &Configuration, key: &[u8], default: u64) -> Result<u64, Box<dyn Error>> {
    Ok(config
        .get_optional_size(b"datastore-rust", key)?
        .unwrap_or(default))
}

fn yesno(config: &Configuration, key: &[u8]) -> Result<bool, Box<dyn Error>> {
    Ok(config
        .get_optional_yesno(b"datastore", key)?
        .unwrap_or(false))
}

fn storage_path(
    config: &Configuration,
    section: &[u8],
    key: &[u8],
    default: &[u8],
) -> Result<PathBuf, Box<dyn Error>> {
    if config.get(section, key).is_some() {
        return Ok(config.get_filename(section, key, &ProcessEnvironment)?);
    }
    let expanded = config.expand_dollar(default, &ProcessEnvironment)?;
    if expanded == default {
        return Err(format!(
            "set [{}] {} or GNUNET_DATA_HOME",
            String::from_utf8_lossy(section),
            String::from_utf8_lossy(key),
        )
        .into());
    }
    Ok(config.expand_filename(&expanded, &ProcessEnvironment)?)
}

pub(crate) enum Storage {
    Heap(backend::RowLimits),
    #[cfg(feature = "sqlite")]
    Sqlite {
        filename: PathBuf,
        limits: backend::RowLimits,
    },
    #[cfg(feature = "postgres")]
    Postgres {
        connection: Box<gnunet_postgres_host::Settings>,
        limits: backend::RowLimits,
    },
    Durable {
        directory: PathBuf,
        limits: backend::Limits,
    },
}

impl Storage {
    fn read(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        let selector = config.get(b"datastore", b"DATABASE");
        let defaults = backend::Limits::default();
        let row_limits = backend::RowLimits {
            max_records: number(config, b"MAX_RECORDS", defaults.max_records)?,
            max_transaction_ops: number(
                config,
                b"MAX_TRANSACTION_OPS",
                defaults.max_transaction_ops,
            )?,
        };
        if selector.is_some_and(|value| value.eq_ignore_ascii_case(b"heap")) {
            return Ok(Self::Heap(row_limits));
        }
        if selector.is_some_and(|value| value.eq_ignore_ascii_case(b"sqlite")) {
            #[cfg(feature = "sqlite")]
            return Ok(Self::Sqlite {
                filename: storage_path(
                    config,
                    b"datastore-sqlite",
                    b"FILENAME",
                    b"${GNUNET_DATA_HOME}/datastore/sqlite.db",
                )?,
                limits: row_limits,
            });
            #[cfg(not(feature = "sqlite"))]
            return Err("DATASTORE SQLite support is disabled in this build".into());
        }
        if selector.is_some_and(|value| value.eq_ignore_ascii_case(b"postgres")) {
            #[cfg(feature = "postgres")]
            return Ok(Self::Postgres {
                connection: Box::new(gnunet_postgres_host::Settings::read(
                    config,
                    b"datastore-postgres",
                )?),
                limits: row_limits,
            });
            #[cfg(not(feature = "postgres"))]
            return Err("DATASTORE PostgreSQL support is disabled in this build".into());
        }
        if let Some(value) = selector
            && !value.eq_ignore_ascii_case(b"rust")
        {
            return Err(format!(
                "unsupported [datastore] DATABASE: {:?}",
                String::from_utf8_lossy(value)
            )
            .into());
        }
        Ok(Self::Durable {
            directory: storage_path(
                config,
                b"datastore-rust",
                b"DIRECTORY",
                b"${GNUNET_DATA_HOME}/datastore/rust",
            )?,
            limits: backend::Limits {
                max_records: row_limits.max_records,
                max_transaction_ops: row_limits.max_transaction_ops,
                max_wal_bytes: size(config, b"MAX_WAL_BYTES", defaults.max_wal_bytes)?,
                checkpoint_bytes: size(config, b"CHECKPOINT_BYTES", defaults.checkpoint_bytes)?,
                garbage_entries: number(config, b"GARBAGE_ENTRIES", defaults.garbage_entries)?,
            },
        })
    }
}

impl fmt::Display for Storage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Heap(_) => f.write_str("heap"),
            #[cfg(feature = "sqlite")]
            Self::Sqlite { .. } => f.write_str("sqlite"),
            #[cfg(feature = "postgres")]
            Self::Postgres { .. } => f.write_str("postgres"),
            Self::Durable { directory, .. } => directory.display().fmt(f),
        }
    }
}

pub(crate) struct Settings {
    pub(crate) storage: Storage,
    pub(crate) service: ServiceSettings,
}

pub(crate) struct ServiceSettings {
    pub(crate) core: Config,
    pub(crate) native: Limits,
    pub(crate) access: UnixAccess,
    pub(crate) options: ServiceOptions,
}

impl Settings {
    pub(crate) fn read(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        let storage = Storage::read(config)?;
        let core_defaults = Config::default();
        let service = Config {
            quota_bytes: config
                .get_optional_size(b"datastore", b"QUOTA")?
                .unwrap_or(5_000_000_000),
            max_value_bytes: number(config, b"MAX_VALUE_BYTES", core_defaults.max_value_bytes)?,
            max_put_evictions: number(
                config,
                b"MAX_PUT_EVICTIONS",
                core_defaults.max_put_evictions,
            )?,
            max_maintenance_evictions: number(
                config,
                b"MAX_MAINTENANCE_EVICTIONS",
                core_defaults.max_maintenance_evictions,
            )?,
        };
        let native_defaults = Limits::default();
        let maintenance_micros =
            config.get_optional_time(b"datastore-rust", b"MAINTENANCE_INTERVAL")?;
        if maintenance_micros == Some(u64::MAX) {
            return Err("MAINTENANCE_INTERVAL cannot be forever".into());
        }
        let maintenance_interval = maintenance_micros
            .map(Duration::from_micros)
            .unwrap_or(native_defaults.maintenance_interval);
        // Refuse a wrapped/unrepresentable native deadline before starting
        // the worker or creating its asynchronous maintenance timer.
        if maintenance_interval.is_zero()
            || std::time::Instant::now()
                .checked_add(maintenance_interval)
                .is_none()
        {
            return Err("MAINTENANCE_INTERVAL must be finite, nonzero and representable".into());
        }
        let native = Limits {
            clients: number(config, b"MAX_CLIENTS", native_defaults.clients)?,
            reservations: number(config, b"MAX_RESERVATIONS", native_defaults.reservations)?,
            worker_queue: number(config, b"WORKER_QUEUE", native_defaults.worker_queue)?,
            io_slice_bytes: number(config, b"IO_SLICE_BYTES", native_defaults.io_slice_bytes)?,
            maintenance_interval,
        };
        Ok(Self {
            storage,
            service: ServiceSettings {
                core: service,
                native,
                access: UnixAccess {
                    match_uid: yesno(config, b"UNIX_MATCH_UID")?,
                    match_gid: yesno(config, b"UNIX_MATCH_GID")?,
                },
                options: service_options(config, b"datastore", ShutdownMode::Immediate)?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_resolves_the_official_filename_independently() -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        let home = std::env::temp_dir().join("datastore-config-test");
        let home_text = home.to_str().ok_or("non-Unicode temporary directory")?;
        config.set_value(b"paths", b"GNUNET_DATA_HOME", Some(home_text.as_bytes()))?;
        config.set_value(b"datastore", b"DATABASE", Some(b"SQLite"))?;
        config.set_value(b"datastore-rust", b"MAX_WAL_BYTES", Some(b"invalid"))?;
        config.set_number(b"datastore-rust", b"MAX_RECORDS", 17)?;
        let Storage::Sqlite { filename, limits } = Storage::read(&config)? else {
            return Err("expected SQLite storage".into());
        };
        assert_eq!(filename, home.join("datastore/sqlite.db"));
        assert_eq!(limits.max_records, 17);
        config.set_value(
            b"datastore-sqlite",
            b"FILENAME",
            Some(b"$GNUNET_DATA_HOME/custom/store.db"),
        )?;
        let Storage::Sqlite { filename, .. } = Storage::read(&config)? else {
            return Err("expected SQLite storage".into());
        };
        assert_eq!(filename, home.join("custom/store.db"));
        Ok(())
    }

    #[test]
    fn heap_has_no_durable_configuration_and_unknown_backends_fail() -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        config.set_value(b"datastore-rust", b"MAX_WAL_BYTES", Some(b"invalid"))?;
        config.set_value(b"datastore", b"DATABASE", Some(b"heap"))?;
        assert!(matches!(Storage::read(&config)?, Storage::Heap(_)));
        config.set_value(b"datastore", b"DATABASE", Some(b"unknown"))?;
        let Err(error) = Storage::read(&config) else {
            return Err("expected unsupported DATASTORE backend".into());
        };
        assert!(
            error
                .to_string()
                .contains("unsupported [datastore] DATABASE")
        );
        Ok(())
    }

    #[cfg(feature = "postgres")]
    #[test]
    fn postgres_reads_shared_bounds_without_local_storage() -> Result<(), Box<dyn Error>> {
        let mut config = Configuration::default();
        config.set_value(b"datastore", b"DATABASE", Some(b"Postgres"))?;
        config.set_value(
            b"datastore-postgres",
            b"CONFIG",
            Some(b"postgresql://localhost/gnunet"),
        )?;
        config.set_value(b"datastore-rust", b"MAX_WAL_BYTES", Some(b"invalid"))?;
        config.set_number(b"datastore-rust", b"MAX_RECORDS", 17)?;
        let storage = Storage::read(&config)?;
        assert_eq!(storage.to_string(), "postgres");
        let Storage::Postgres { limits, .. } = storage else {
            return Err("expected PostgreSQL storage".into());
        };
        assert_eq!(limits.max_records, 17);
        Ok(())
    }
}

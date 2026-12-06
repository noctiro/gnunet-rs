//! The shared service and offline database selection.
use crate::{backend, snapshot};
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_namestore::Limits;
use gnunet_types::Error;
use std::path::PathBuf;

const SECTION: &[u8] = b"namestore-rust";
type Failure = Box<dyn std::error::Error>;

/// Selected NAMESTORE backend and its validated service settings.
#[non_exhaustive]
pub enum Selection {
    /// Private native snapshot.
    Snapshot(Options),
    /// One PostgreSQL session and its native Rust inventory schema.
    #[cfg(feature = "postgres")]
    Postgres(Box<super::postgres::Options>),
    /// One exclusive SQLite connection and its native Rust inventory schema.
    #[cfg(feature = "sqlite")]
    Sqlite(super::sqlite::Options),
}

impl Selection {
    /// Read the service selector, or use the official dbtool plugin override.
    /// An absent selector chooses native snapshots.
    ///
    /// # Errors
    /// Refuses unrecognized plugins or inconsistent backend settings.
    pub fn read(config: &Configuration, plugin: Option<&[u8]>) -> Result<Self, Failure> {
        match plugin.or_else(|| config.get(b"namestore", b"DATABASE")) {
            None | Some(b"rust") => Ok(Self::Snapshot(Options::read(config)?)),
            #[cfg(feature = "postgres")]
            Some(b"postgres") => Ok(Self::Postgres(Box::new(super::postgres::Options::read(
                config,
                limits(config)?,
            )?))),
            #[cfg(not(feature = "postgres"))]
            Some(b"postgres") => Err("NAMESTORE PostgreSQL is not enabled in this build".into()),
            #[cfg(feature = "sqlite")]
            Some(b"sqlite") => read_sqlite(config).map(Self::Sqlite),
            #[cfg(not(feature = "sqlite"))]
            Some(b"sqlite") => Err("NAMESTORE SQLite is not enabled in this build".into()),
            Some(_) => Err("unsupported NAMESTORE database backend".into()),
        }
    }

    /// Complete an offline initialization or reset under the selected writer lease.
    ///
    /// # Errors
    /// Returns configuration, ownership, recovery or persistence failure.
    pub fn maintain(self, action: super::Maintenance) -> Result<(), Failure> {
        match self {
            Self::Snapshot(options) => options.maintain(action)?,
            #[cfg(feature = "postgres")]
            Self::Postgres(options) => options.maintain(action)?,
            #[cfg(feature = "sqlite")]
            Self::Sqlite(options) => options.maintain(action)?,
        }
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
fn read_sqlite(config: &Configuration) -> Result<super::sqlite::Options, Failure> {
    const SECTION: &[u8] = b"namestore-sqlite";
    let filename = if config.get(SECTION, b"FILENAME").is_some() {
        config.get_filename(SECTION, b"FILENAME", &ProcessEnvironment)?
    } else {
        let raw = b"${GNUNET_DATA_HOME}/namestore/sqlite.db";
        let expanded = config.expand_dollar(raw, &ProcessEnvironment)?;
        if expanded == raw {
            return Err("set [namestore-sqlite] FILENAME or GNUNET_DATA_HOME".into());
        }
        config.expand_filename(&expanded, &ProcessEnvironment)?
    };
    let initialize = config
        .get_optional_yesno(SECTION, b"INIT_ON_CONNECT")?
        .unwrap_or(true);
    Ok(super::sqlite::Options::new(
        filename,
        limits(config)?,
        initialize,
    )?)
}

/// Validated storage path, inventory limits and on-disk body bound.
pub struct Options {
    pub(super) directory: PathBuf,
    pub(super) limits: Limits,
    pub(super) backend: backend::Limits,
}

impl Options {
    /// Bind the storage bounds to an absolute native path.
    ///
    /// # Errors
    /// Refuses relative paths and invalid or inconsistent inventory and body bounds.
    pub fn new(directory: PathBuf, limits: Limits, body_bytes: usize) -> Result<Self, Error> {
        validate_limits(limits)?;
        if !directory.is_absolute() {
            return Err(Error::InvalidInput);
        }
        if body_bytes < limits.image_bytes.max(snapshot::MIN_BODY_BYTES)
            || body_bytes > snapshot::MAX_BODY_BYTES
        {
            return Err(Error::Capacity);
        }
        Ok(Self {
            directory,
            limits,
            backend: backend::Limits { body_bytes },
        })
    }

    /// Read the same storage profile for the offline tool and the live service.
    ///
    /// # Errors
    /// Refuses missing, malformed or inconsistent storage settings.
    pub fn read(config: &Configuration) -> Result<Self, Failure> {
        let directory = if config.get(SECTION, b"DIRECTORY").is_some() {
            config.get_filename(SECTION, b"DIRECTORY", &ProcessEnvironment)?
        } else {
            let raw = b"${GNUNET_DATA_HOME}/namestore-rust-v1";
            let expanded = config.expand_dollar(raw, &ProcessEnvironment)?;
            if expanded == raw {
                return Err("set [namestore-rust] DIRECTORY or GNUNET_DATA_HOME".into());
            }
            config.expand_filename(&expanded, &ProcessEnvironment)?
        };
        let limits = limits(config)?;
        let body_bytes = size(config, b"STORE_BODY_BYTES", snapshot::DEFAULT_BODY_BYTES)?;
        Ok(Self::new(directory, limits, body_bytes)?)
    }

    /// Maximum canonical body for the service's snapshot encoder.
    #[must_use]
    pub const fn body_bytes(&self) -> usize {
        self.backend.body_bytes
    }
}

fn limits(config: &Configuration) -> Result<Limits, Failure> {
    let d = Limits::default();
    let limits = Limits {
        rows: value(config, b"MAX_LABELS", d.rows, Configuration::get_number)?,
        zones: value(config, b"MAX_ZONES", d.zones, Configuration::get_number)?,
        label_bytes: size(config, b"LABEL_BYTES", d.label_bytes)?,
        label_input_bytes: size(config, b"LABEL_INPUT_BYTES", d.label_input_bytes)?,
        hint_bytes: size(config, b"HINT_BYTES", d.hint_bytes)?,
        records_per_set: value(
            config,
            b"RECORDS_PER_SET",
            d.records_per_set,
            Configuration::get_number,
        )?,
        record_bytes: size(config, b"RECORD_BYTES", d.record_bytes)?,
        batch: value(config, b"BATCH_SETS", d.batch, Configuration::get_number)?,
        image_bytes: size(config, b"IMAGE_BYTES", d.image_bytes)?,
        retained_bytes: size(config, b"RETAINED_BYTES", d.retained_bytes)?,
    };
    validate_limits(limits)?;
    Ok(limits)
}

fn validate_limits(limits: Limits) -> Result<(), Error> {
    limits.validate()?;
    if limits.rows > 16384 || limits.retained_bytes > 256 * 1024 * 1024 {
        return Err(Error::Capacity);
    }
    Ok(())
}

fn size(config: &Configuration, key: &[u8], default: usize) -> Result<usize, Failure> {
    value(config, key, default, Configuration::get_size)
}

fn value(
    config: &Configuration,
    key: &[u8],
    default: usize,
    read: impl FnOnce(&Configuration, &[u8], &[u8]) -> Result<u64, gnunet_config::Error>,
) -> Result<usize, Failure> {
    if config.get(SECTION, key).is_some() {
        Ok(usize::try_from(read(config, SECTION, key)?)?)
    } else {
        Ok(default)
    }
}

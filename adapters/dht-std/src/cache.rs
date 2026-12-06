//! Selected storage and resource limits for DHT's volatile DATACACHE.

use gnunet_dht::service::{Instance, Limits, LocalOwner};
use gnunet_types::Error;

#[cfg(feature = "postgres")]
mod postgres;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod replies;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod sql_policy;
#[cfg(feature = "sqlite")]
mod sqlite;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod worker;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) use worker::{Completion, Port};

pub(crate) enum Backend {
    Heap,
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    Database(Database),
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub(crate) enum Database {
    #[cfg(feature = "postgres")]
    Postgres(std::sync::Arc<gnunet_postgres_host::Settings>),
    #[cfg(feature = "sqlite")]
    Sqlite(sqlite::Location),
}

impl Backend {
    #[cfg(feature = "startup")]
    pub(crate) fn read(
        config: &gnunet_config::Configuration,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match config.get(b"dhtcache", b"DATABASE") {
            None | Some(b"heap") => Ok(Self::Heap),
            #[cfg(feature = "postgres")]
            Some(b"postgres") => Ok(Self::Database(Database::Postgres(std::sync::Arc::new(
                gnunet_postgres_host::Settings::read_with_default(
                    config,
                    b"datacache-postgres",
                    b"postgres:///gnunet",
                )?,
            )))),
            #[cfg(feature = "sqlite")]
            Some(b"sqlite") => {
                let in_memory = config
                    .get_optional_yesno(b"datacache-sqlite", b"IN_MEMORY")?
                    .unwrap_or(false);
                Ok(Self::Database(Database::Sqlite(if in_memory {
                    sqlite::Location::Memory
                } else {
                    sqlite::Location::Temporary
                })))
            }
            Some(_) => Err("unsupported [dhtcache] DATABASE for this DHT build".into()),
        }
    }

    pub(crate) fn local_owner<'id>(
        &self,
        instance: &'id mut Instance,
        limits: Limits,
    ) -> Result<LocalOwner<'id>, Error> {
        match self {
            Self::Heap => LocalOwner::new(instance, limits),
            #[cfg(any(feature = "postgres", feature = "sqlite"))]
            Self::Database(_) => LocalOwner::with_external_cache(instance, limits, QUEUE),
        }
    }
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
use {gnunet_dht::service::CacheQueueLimits, std::num::NonZeroUsize};

#[cfg(any(feature = "postgres", feature = "sqlite"))]
const QUEUE: CacheQueueLimits = CacheQueueLimits {
    requests: NonZeroUsize::new(16).unwrap(),
    bytes: NonZeroUsize::new(2 * 1024 * 1024).unwrap(),
};

#[cfg(any(feature = "postgres", feature = "sqlite"))]
#[derive(Clone, Copy)]
struct CacheLimits {
    records: usize,
    payload_bytes: usize,
    path_bytes: usize,
    block_bytes: usize,
    approximate_keys: usize,
    reply_bytes: usize,
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
impl From<crate::Limits> for CacheLimits {
    fn from(limits: crate::Limits) -> Self {
        Self {
            records: limits.local.cache_records,
            payload_bytes: limits.local.cache_bytes,
            path_bytes: limits.network.cache_path_bytes,
            block_bytes: limits.local.block_bytes,
            approximate_keys: limits.local.approximate_keys,
            reply_bytes: limits.local.output_bytes.max(limits.network.output_bytes),
        }
    }
}

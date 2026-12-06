//! Bounds for the optional FS cache and replication queues.
use super::{interval, interval_in, number};
use gnunet_config::Configuration;
use gnunet_fs::gap::storage::Limits;
use std::error::Error;

const MAX_QUEUE_ROWS: usize = 64;

#[derive(Clone, Copy)]
struct Cache {
    rows: usize,
    busy_pause_us: u64,
}

#[derive(Clone, Copy)]
struct Migration {
    rows: usize,
    selection_interval_us: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Settings {
    cache: Option<Cache>,
    migration: Option<Migration>,
}

impl Settings {
    pub(super) fn read(config: &Configuration, routes: usize) -> Result<Self, Box<dyn Error>> {
        let defaults = Limits::default();
        let cache = if config
            .get_optional_yesno(b"fs", b"CONTENT_CACHING")?
            .unwrap_or(defaults.caching)
        {
            Some(Cache {
                rows: queue_rows(config, b"GAP_CACHE_QUEUE", 4)?,
                busy_pause_us: interval(config, b"GAP_CACHE_BUSY_PAUSE", defaults.busy_pause_us)?,
            })
        } else {
            None
        };
        let migration = if config
            .get_optional_yesno(b"fs", b"CONTENT_PUSHING")?
            .unwrap_or(defaults.pushing)
        {
            if routes < 2 {
                return Err("FS content pushing requires at least two GAP routes".into());
            }
            Some(Migration {
                rows: queue_rows(config, b"GAP_MIGRATION_QUEUE", 8)?,
                selection_interval_us: interval_in(
                    config,
                    b"fs",
                    b"MIN_MIGRATION_DELAY",
                    defaults.selection_interval_us,
                )?,
            })
        } else {
            None
        };
        Ok(Self { cache, migration })
    }

    pub(crate) fn cache_len(self) -> usize {
        self.cache.map_or(0, |cache| cache.rows)
    }

    pub(crate) fn migration_len(self) -> usize {
        self.migration.map_or(0, |migration| migration.rows)
    }

    pub(crate) fn limits(self) -> Limits {
        let defaults = Limits::default();
        Limits {
            caching: self.cache.is_some(),
            pushing: self.migration.is_some(),
            selection_interval_us: self
                .migration
                .map_or(defaults.selection_interval_us, |migration| {
                    migration.selection_interval_us
                }),
            // We still send a bounded STOP for unsolicited PUTs with caching off.
            busy_pause_us: self
                .cache
                .map_or(defaults.busy_pause_us, |cache| cache.busy_pause_us),
        }
    }
}

fn queue_rows(config: &Configuration, key: &[u8], default: usize) -> Result<usize, Box<dyn Error>> {
    let rows = number(config, key, default)?;
    if !(1..=MAX_QUEUE_ROWS).contains(&rows) {
        return Err("GAP storage queue size must be between 1 and 64".into());
    }
    Ok(rows)
}

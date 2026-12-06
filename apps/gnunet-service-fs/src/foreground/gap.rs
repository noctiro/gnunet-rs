//! Bounded backing allocated only for the selected anonymous transport.
use crate::{peer, settings::filled};
use gnunet_fs::gap::{self, privacy, storage};
use gnunet_types::Error;
use std::error::Error as Cause;

pub(super) struct Buffers<'id, 'bytes> {
    pub config: peer::Settings,
    pub neighbors: Vec<gap::NeighborSlot>,
    pub routes: Vec<gap::RouteSlot<'bytes>>,
    pub paths: Vec<gap::PathSlot>,
    pub output: Vec<u8>,
    pub credits: Vec<privacy::CreditSlot<'id>>,
    pub intents: Vec<privacy::IntentSlot<'id>>,
    pub storage_peers: Vec<storage::PeerSlot<'id>>,
    pub cache: Vec<storage::CacheSlot<'id, 'bytes>>,
    pub migration: Vec<storage::MigrationSlot<'id, 'bytes>>,
}

impl Buffers<'_, '_> {
    pub(super) fn new(config: peer::Settings) -> Result<Self, Box<dyn Cause>> {
        Ok(Self {
            config,
            neighbors: filled(config.neighbors, gap::NeighborSlot::default())?,
            routes: slots(config.routes, || {
                gap::RouteSlot::with_result_limit(config.frame_bytes)
            })?,
            paths: filled(config.paths, gap::PathSlot::default())?,
            output: filled(config.frame_bytes, 0)?,
            credits: filled(config.cover_classes, privacy::CreditSlot::new())?,
            intents: filled(config.mix_queue, privacy::IntentSlot::new())?,
            storage_peers: filled(config.native.peer_records, storage::PeerSlot::new())?,
            cache: slots(config.storage.cache_len(), || {
                storage::CacheSlot::with_frame_limit(config.frame_bytes)
            })?,
            migration: slots(config.storage.migration_len(), || {
                storage::MigrationSlot::with_frame_limit(config.frame_bytes)
            })?,
        })
    }
}

fn slots<T>(count: usize, make: impl FnMut() -> T) -> Result<Vec<T>, Error> {
    let mut result = Vec::new();
    result
        .try_reserve_exact(count)
        .map_err(|_| Error::Capacity)?;
    result.resize_with(count, make);
    Ok(result)
}

//! Qualified snapshot, decoded inventory and policy for one service start.

use super::{Error, Fault, Inventory, Limits};
use gnunet_revocation::RevocationConfig;
use gnunet_snapshot_host::{
    Namespace,
    backend::{Limits as StoreLimits, Loaded, Store},
};
use std::path::Path;

pub(crate) struct Recovered {
    pub(super) store: Store,
    pub(super) inventory: Inventory,
    pub(super) policy: RevocationConfig,
    pub(super) limits: Limits,
}

impl Recovered {
    pub(crate) fn open(
        directory: &Path,
        policy: RevocationConfig,
        limits: Limits,
    ) -> Result<Self, Error> {
        validate(policy, limits)?;
        let (store, loaded) = Store::open(
            Namespace::Revocation,
            directory,
            StoreLimits {
                body_bytes: limits.snapshot_bytes,
            },
        )
        .map_err(|error| Error::Storage(error.into()))?;
        Self::from_checked(store, loaded, policy, limits)
    }

    pub(super) fn from_store(
        store: Store,
        loaded: Loaded,
        policy: RevocationConfig,
        limits: Limits,
    ) -> Result<Self, Error> {
        validate(policy, limits)?;
        Self::from_checked(store, loaded, policy, limits)
    }

    fn from_checked(
        mut store: Store,
        loaded: Loaded,
        policy: RevocationConfig,
        limits: Limits,
    ) -> Result<Self, Error> {
        if store.namespace() != Namespace::Revocation
            || loaded.namespace() != Namespace::Revocation
            || store.generation() != loaded.generation()
        {
            return Err(Fault::Authentication.into());
        }
        let mut inventory = Inventory::recover(loaded, limits.certificates, limits.snapshot_bytes)?;
        // An existing marked root without an image fails closed. A fresh one
        // acquires a committed generation before it can become a live service.
        if inventory.generation() == 0 {
            let committed = store
                .commit(0, inventory.genesis_body()?)
                .map_err(Error::Storage)?;
            inventory.finish_genesis(committed)?;
        }
        Ok(Self {
            store,
            inventory,
            policy,
            limits,
        })
    }
}

fn validate(policy: RevocationConfig, limits: Limits) -> Result<(), Error> {
    limits.validate()?;
    if policy.matching_bits >= 512 || policy.epoch_duration == 0 {
        return Err(Fault::Authentication.into());
    }
    Ok(())
}

//! Explicit caller-owned live configuration, separate from connection authority.
use crate::ConnectError;
use gnunet_config::Configuration;
use std::{
    io, mem,
    sync::{Arc, Mutex},
};

/// A shared configuration object corresponding to a caller-retained native cfg.
/// Replacing it performs no I/O, wake, reconnect, cancellation or callback. Each
/// documented service effect samples it independently; active attempts and
/// streams keep the parameters they already sampled. Locks never cross await.
#[derive(Clone)]
pub struct LiveConfiguration(Arc<Mutex<Arc<Configuration>>>);
impl LiveConfiguration {
    pub(crate) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    /// Own a configuration and expose explicitly shared read/update authority.
    pub fn new(configuration: Configuration) -> Self {
        Self(Arc::new(Mutex::new(Arc::new(configuration))))
    }
    /// Pin the current read-only values. Lookups and observer calls happen
    /// after unlocking, and replacement cannot change an already pinned view.
    pub(crate) fn current(&self) -> Result<Arc<Configuration>, ConnectError> {
        self.0
            .lock()
            .map(|current| current.clone())
            .map_err(|_| io::Error::other("live configuration lock poisoned").into())
    }

    /// Copy one coherent current configuration without opening any socket.
    pub fn snapshot(&self) -> Result<Configuration, ConnectError> {
        // Duplication may discover bootstrap paths. Do it at the caller's
        // selection boundary, without holding the replacement lock.
        Ok(self.current()?.duplicate()?)
    }

    /// Replace the configuration as one synchronous action. This does not change
    /// cached MQ fields or wake a pending drive/connection future by itself.
    pub fn replace(&self, configuration: Configuration) -> Result<(), ConnectError> {
        let next = Arc::new(configuration);
        let previous = {
            let mut current = self
                .0
                .lock()
                .map_err(|_| io::Error::other("live configuration lock poisoned"))?;
            mem::replace(&mut *current, next)
        };
        // The previous observer can own caller resources with destructors.
        drop(previous);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Weak,
        atomic::{AtomicBool, Ordering},
    };

    struct ObserverOwner {
        live: Weak<Mutex<Arc<Configuration>>>,
        unlocked: Arc<AtomicBool>,
    }

    impl Drop for ObserverOwner {
        fn drop(&mut self) {
            self.unlocked.store(
                self.live
                    .upgrade()
                    .is_some_and(|live| live.try_lock().is_ok()),
                Ordering::Relaxed,
            );
        }
    }

    #[test]
    fn replacement_drops_observer_resources_after_unlocking() -> Result<(), ConnectError> {
        let live = LiveConfiguration::new(Configuration::default());
        let unlocked = Arc::new(AtomicBool::new(false));
        let owner = ObserverOwner {
            live: Arc::downgrade(&live.0),
            unlocked: Arc::clone(&unlocked),
        };
        let mut observed = Configuration::default();
        drop(observed.observe(Some(Arc::new(move |_| {
            let _keep = &owner;
        }))));
        live.replace(observed)?;
        live.replace(Configuration::default())?;
        if unlocked.load(Ordering::Relaxed) {
            Ok(())
        } else {
            Err(io::Error::other("observer resources dropped with configuration locked").into())
        }
    }
}

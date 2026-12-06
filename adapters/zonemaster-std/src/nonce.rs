//! Durable per-official-storage-key expiration allocation before any sealing.
//! No secret or record body is stored here. This is a private local namespace,
//! not a GNUnet protocol, a key import format, or proof of unknown prior history.
use gnunet_snapshot_host::backend::{
    Committed, Continuity, Failure as StoreFailure, Loaded, Namespace, Update,
};
use gnunet_types::Error as Fault;
use gnunet_zonemaster::material::{ExpirationRequest, Expirations};
use std::{
    error::Error,
    fmt,
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, TryLockError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tokio::time::Instant;
mod ledger;
use ledger::{Capacity, Image, Prepared};

const CONTENTION_RETRY: Duration = Duration::from_millis(2);

#[derive(Clone, Debug)]
enum Location {
    Direct(PathBuf),
    #[cfg(feature = "program")]
    Managed {
        root: PathBuf,
        directory: PathBuf,
    },
}

impl Location {
    fn transact<T>(
        &self,
        continuity: &mut Continuity,
        capacity: Capacity,
        update: impl FnOnce(Update<'_>, Loaded) -> T,
    ) -> Result<T, StoreFailure> {
        let namespace = Namespace::GnsPublication;
        let limits = capacity.store_limits();
        match self {
            Self::Direct(directory) => {
                continuity.with_durable(namespace, directory, limits, update)
            }
            #[cfg(feature = "program")]
            Self::Managed { root, directory } => {
                continuity.with_provisioning(namespace, root, directory, limits, update)
            }
        }
    }
}

pub(crate) fn absolute_without_parent(path: &Path) -> bool {
    path.is_absolute() && !path.components().any(|part| part == Component::ParentDir)
}

/// Explicit shared persistent namespace and lifetime-history bound. Construction
/// performs no IO; the ordinary worker opens this selected directory only after
/// UID/PROGRAM setup and actual source/job admission.
#[derive(Clone, Debug)]
pub struct Config {
    location: Location,
    capacity: Capacity,
}
impl Config {
    /// Select an absolute namespace with an existing, durable parent.
    /// All cooperating publishers for a zone must retain and select the same ledger.
    pub fn new(directory: PathBuf, maximum_keys: usize) -> Result<Self, Fault> {
        if !absolute_without_parent(&directory) || directory.file_name().is_none() {
            return Err(Fault::InvalidInput);
        }
        Self::with_location(Location::Direct(directory), maximum_keys)
    }

    /// Select an absolute namespace below a provisioned or service-managed root.
    #[cfg(feature = "program")]
    pub(crate) fn managed(
        root: PathBuf,
        directory: PathBuf,
        maximum_keys: usize,
    ) -> Result<Self, Fault> {
        if !absolute_without_parent(&root)
            || !absolute_without_parent(&directory)
            || directory == root
            || !directory.starts_with(&root)
        {
            return Err(Fault::InvalidInput);
        }
        Self::with_location(Location::Managed { root, directory }, maximum_keys)
    }

    fn with_location(location: Location, maximum_keys: usize) -> Result<Self, Fault> {
        Ok(Self {
            location,
            capacity: Capacity::new(maximum_keys)?,
        })
    }
}

/// Original allocation failure, without a printable storage key or body.
#[derive(Debug)]
pub struct Failure {
    stage: &'static str,
    reason: Fault,
    original: Option<Box<dyn Error + Send + Sync>>,
}
impl Failure {
    fn state(stage: &'static str, reason: Fault) -> Self {
        Self {
            stage,
            reason,
            original: None,
        }
    }
    fn store(error: impl Into<Arc<StoreFailure>>) -> Self {
        let error = error.into();
        Self {
            stage: "qualified-store",
            reason: error.reason,
            original: Some(Box::new(error)),
        }
    }
    fn interrupted(reason: Fault, waiting: Option<Arc<Self>>) -> Arc<Self> {
        Arc::new(Self {
            stage: "original-reservation-wait",
            reason,
            original: waiting.map(|e| Box::new(e) as Box<dyn Error + Send + Sync>),
        })
    }
    /// Pure classification only; the original native cause remains in this value.
    #[must_use]
    pub const fn reason(&self) -> Fault {
        self.reason
    }
    pub(crate) fn has_original(&self) -> bool {
        self.original.is_some()
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "GNS expiration authority {}: {:?}",
            self.stage, self.reason
        )?;
        if let Some(error) = &self.original {
            write!(f, "; original: {error}")?;
        }
        Ok(())
    }
}
impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original.as_ref().map(|e| e.as_ref() as &dyn Error)
    }
}
/// Actual successful local allocation transaction. Cloning this observation does
/// not mint an assignment or authorize another seal, submission or remote ACK.
#[derive(Clone, Copy, Debug)]
pub struct Receipt {
    committed: Committed,
    allocations: u8,
}
impl Receipt {
    /// Actual synchronized/read-back namespace generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.committed.generation()
    }
    /// Distinct nonce values irrevocably reserved by this original transaction.
    #[must_use]
    pub const fn allocations(self) -> u8 {
        self.allocations
    }
}
pub(crate) struct Granted {
    pub(crate) expirations: Expirations,
    pub(crate) receipt: Receipt,
}

/// One process's bounded coordination, with no cached ledger image or ranges.
/// The concrete snapshot lease serializes every cooperating process; the local
/// try-lock avoids redundant concurrent full-image loads in this same pool.
pub(crate) struct Authority {
    config: Config,
    serial: Mutex<Continuity>,
    failure: OnceLock<Arc<Failure>>,
    observed: AtomicBool,
    latest: Mutex<Option<Receipt>>,
}
impl Authority {
    pub(crate) fn new(config: Config) -> Self {
        Self {
            config,
            serial: Mutex::new(Continuity::default()),
            failure: OnceLock::new(),
            observed: AtomicBool::new(false),
            latest: Mutex::new(None),
        }
    }
    fn fence(&self, error: Failure) -> Arc<Failure> {
        let error = Arc::new(error);
        let _first = self.failure.set(error.clone());
        self.failure.get().cloned().unwrap_or(error)
    }
    pub(crate) fn panicked(&self) -> Arc<Failure> {
        // A different worker may already have fenced an independent IO failure.
        // Keep this actual panic as its own cause, while still fencing new work.
        let error = Arc::new(Failure::state(
            "sealing-worker-panicked",
            Fault::OutcomeUnknown,
        ));
        let _first = self.failure.set(error.clone());
        error
    }
    pub(crate) fn failure(&self) -> Option<Arc<Failure>> {
        self.failure.get().cloned()
    }
    pub(crate) fn observe_failure(&self, error: &Arc<Failure>) -> bool {
        if self
            .failure
            .get()
            .is_some_and(|first| Arc::ptr_eq(first, error))
        {
            !self.observed.swap(true, Ordering::AcqRel)
        } else {
            true
        }
    }
    /// First original fenced error survives closure of the completion channel.
    pub(crate) fn take_failure(&self) -> Option<Arc<Failure>> {
        let error = self.failure.get()?;
        (!self.observed.swap(true, Ordering::AcqRel)).then(|| error.clone())
    }
    /// Only metadata, never a retained counter body. Called after actual joins.
    pub(crate) fn take_latest(&self) -> Option<Receipt> {
        match self.latest.lock() {
            Ok(mut latest) => latest.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        }
    }
    fn interruption(stop: &AtomicBool, cancel: &AtomicBool, hard: Instant) -> Option<Fault> {
        if stop.load(Ordering::Acquire) || cancel.load(Ordering::Acquire) {
            Some(Fault::Cancelled)
        } else if Instant::now() >= hard {
            Some(Fault::Deadline)
        } else {
            None
        }
    }
    pub(crate) fn reserve(
        &self,
        request: ExpirationRequest,
        stop: &AtomicBool,
        cancel: &AtomicBool,
        hard: Instant,
    ) -> Result<Granted, Arc<Failure>> {
        let mut fresh = None;
        let mut waiting = None;
        loop {
            if let Some(error) = self.failure.get() {
                return Err(error.clone());
            }
            if let Some(reason) = Self::interruption(stop, cancel, hard) {
                return Err(Failure::interrupted(reason, waiting));
            }
            let mut guard = match self.serial.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::WouldBlock) => {
                    thread::sleep(CONTENTION_RETRY);
                    continue;
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Err(self.fence(Failure::state("allocation-owner-poisoned", Fault::Io)));
                }
            };
            if let Some(error) = self.failure.get() {
                return Err(error.clone());
            }
            if let Some(reason) = Self::interruption(stop, cancel, hard) {
                return Err(Failure::interrupted(reason, waiting));
            }
            // Preflight everything needed to commit the first image before
            // opening a namespace that could still be created.
            if !guard.is_bound() && fresh.is_none() {
                fresh = Some(Prepared::initial(&request).map_err(Arc::new)?);
            }
            match self.config.location.transact(
                &mut guard,
                self.config.capacity,
                |update, loaded| self.update(update, loaded, &request, fresh.take()),
            ) {
                Ok(result) => return result,
                Err(error) if error.can_retry_open() => {
                    if waiting.is_none() {
                        waiting = Some(Arc::new(Failure::store(error)));
                    }
                    drop(guard);
                    thread::sleep(CONTENTION_RETRY);
                }
                Err(error) => return Err(self.fence(Failure::store(error))),
            }
        }
    }

    fn update(
        &self,
        update: Update<'_>,
        loaded: Loaded,
        request: &ExpirationRequest,
        fresh: Option<Prepared>,
    ) -> Result<Granted, Arc<Failure>> {
        let prepared = if loaded.generation() == 0 {
            if !loaded.created_directory() {
                return Err(self.fence(Failure::state(
                    "marked-canonical-image-required",
                    Fault::Storage,
                )));
            }
            fresh
                .ok_or_else(|| self.fence(Failure::state("first-image-required", Fault::Storage)))?
        } else {
            let image = Image::recover(loaded.into_body(), self.config.capacity)
                .map_err(|error| self.fence(Failure::state("canonical-body", error)))?;
            image.assign(request).map_err(Arc::new)?
        };
        // Complete an admitted reservation without splitting initialization
        // from its commit. The caller checks its interest again before sealing.
        let Prepared { body, expirations } = prepared;
        let committed = update
            .commit(body)
            .map_err(|error| self.fence(Failure::store(error)))?;
        let receipt = Receipt {
            committed,
            allocations: expirations.allocations(),
        };
        match self.latest.lock() {
            Ok(mut latest) => *latest = Some(receipt),
            Err(poisoned) => *poisoned.into_inner() = Some(receipt),
        }
        Ok(Granted {
            expirations,
            receipt,
        })
    }
}

#[cfg(all(test, unix))]
mod tests;

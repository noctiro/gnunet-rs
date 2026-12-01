//! Immutable inventory rows and byte accounting shared by live revisions.

use crate::{ChangeKind, MAX_NAME_BYTES, SecretKey, SecretKeyView};
use alloc::{borrow::Cow, vec::Vec};
use atomic_waker::AtomicWaker;
use core::{
    alloc::Layout,
    fmt,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    task::Waker,
};
use gnunet_types::Error;
use triomphe::{Arc, HeaderWithLength, ThinArc};

struct Budget {
    used: AtomicUsize,
    limit: usize,
    released: AtomicWaker,
}

impl Budget {
    fn hold(account: &Arc<Self>, bytes: usize) -> Result<Charge, Error> {
        account
            .used
            .try_update(Relaxed, Relaxed, |used| {
                used.checked_add(bytes)
                    .filter(|total| *total <= account.limit)
            })
            .map_err(|_| Error::Capacity)?;
        Ok(Charge {
            budget: account.clone(),
            bytes,
        })
    }
}

struct Charge {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Relaxed);
        self.budget.released.wake();
    }
}

fn inline_bytes<H, T>(len: usize) -> Result<usize, Error> {
    // A ThinArc allocation contains one refcount, a header with its slice
    // length, and the inline tail. Include alignment but not allocator metadata.
    let tail = Layout::array::<T>(len).map_err(|_| Error::Overflow)?;
    let (body, _) = Layout::new::<HeaderWithLength<H>>()
        .extend(tail)
        .map_err(|_| Error::Overflow)?;
    let (allocation, _) = Layout::new::<AtomicUsize>()
        .extend(body.pad_to_align())
        .map_err(|_| Error::Overflow)?;
    Ok(allocation.pad_to_align().size())
}

struct Row {
    key: SecretKey,
    // A caller can construct an ego before it belongs to an inventory.
    charge: Option<Charge>,
}

/// One immutable ego. Its owner erases the private key when the last revision
/// containing the row is released.
pub struct Ego(ThinArc<Row, u8>);

impl Ego {
    /// Construct an ego with a raw UTF-8 name. `Core::new` additionally
    /// requires the name to be canonical lowercase NFD and unique.
    ///
    /// # Errors
    /// Rejects invalid names and allocation refusal.
    pub fn new(name: impl AsRef<[u8]>, key: SecretKey) -> Result<Self, Error> {
        let name = name.as_ref();
        if name.len() > MAX_NAME_BYTES || name.contains(&0) || core::str::from_utf8(name).is_err() {
            return Err(Error::InvalidInput);
        }
        Self::allocate(name, key, None)
    }

    /// Current UTF-8 name, excluding NUL.
    pub fn name(&self) -> &[u8] {
        &self.0.slice
    }

    /// Opaque private key owner; exposure is explicit on that owner.
    pub fn key(&self) -> &SecretKey {
        &self.0.header.header.key
    }

    fn allocate(name: &[u8], key: SecretKey, charge: Option<Charge>) -> Result<Self, Error> {
        ThinArc::try_from_header_and_slice(Row { key, charge }, name)
            .map(Self)
            .map_err(|_| Error::Capacity)
    }

    fn admit(&mut self, budget: &Arc<Budget>) -> Result<(), Error> {
        let bytes = inline_bytes::<Row, u8>(self.name().len())?;
        self.0.with_arc_mut(|row| {
            let header = Arc::get_mut(row).ok_or(Error::Conflict)?.header_mut();
            if header.charge.is_some() {
                return Err(Error::Conflict);
            }
            header.charge = Some(Budget::hold(budget, bytes)?);
            Ok(())
        })
    }

    fn new_admitted(name: &[u8], key: SecretKey, budget: &Arc<Budget>) -> Result<Self, Error> {
        let charge = Budget::hold(budget, inline_bytes::<Row, u8>(name.len())?)?;
        Self::allocate(name, key, Some(charge))
    }

    fn retain(&self) -> Self {
        Self(self.0.clone())
    }
}

impl fmt::Debug for Ego {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ego")
            .field("name_bytes", &self.name().len())
            .finish_non_exhaustive()
    }
}

pub(super) enum Edit<'a> {
    Create {
        name: Cow<'a, [u8]>,
        key: SecretKeyView<'a>,
    },
    Rename {
        index: usize,
        name: Cow<'a, [u8]>,
    },
    Delete {
        index: usize,
    },
}

pub(super) struct Affected {
    pub(super) kind: ChangeKind,
    pub(super) before: Option<usize>,
    pub(super) after: Option<usize>,
}

impl Edit<'_> {
    pub(super) fn affected(&self) -> Affected {
        match *self {
            Self::Create { .. } => Affected {
                kind: ChangeKind::Create,
                before: None,
                after: Some(0),
            },
            Self::Rename { index, .. } => Affected {
                kind: ChangeKind::Rename,
                before: Some(index),
                after: Some(index),
            },
            Self::Delete { index } => Affected {
                kind: ChangeKind::Delete,
                before: Some(index),
                after: None,
            },
        }
    }
}

struct Revision {
    number: u64,
    charge: Charge,
}

/// Immutable inventory in official enumeration order. Cloning a snapshot
/// retains its allocation without copying names or keys.
#[derive(Clone)]
pub struct Snapshot(ThinArc<Revision, Ego>);

impl Snapshot {
    /// Borrow rows in official enumeration order (newest creations first).
    pub fn egos(&self) -> &[Ego] {
        &self.0.slice
    }

    /// Process-local committed inventory revision, independent of disk epochs.
    pub fn revision(&self) -> u64 {
        self.0.header.header.number
    }

    fn budget(&self) -> &Arc<Budget> {
        &self.0.header.header.charge.budget
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.budget().used.load(Relaxed)
    }

    pub(super) fn set_release_waker(&self, waker: Option<&Waker>) {
        let released = &self.budget().released;
        match waker {
            Some(waker) => released.register(waker),
            None => drop(released.take()),
        }
    }

    pub(super) fn initial(mut rows: Vec<Ego>, limit: usize) -> Result<Self, Error> {
        let budget = Arc::try_new(Budget {
            used: AtomicUsize::new(0),
            limit,
            released: AtomicWaker::new(),
        })
        .map_err(|_| Error::Capacity)?;
        let charge = Budget::hold(&budget, inline_bytes::<Revision, Ego>(rows.len())?)?;
        for row in &mut rows {
            row.admit(&budget)?;
        }
        Self::allocate(rows.into_iter(), 0, charge)
    }

    pub(super) fn revised(&self, next: u64, edit: Edit<'_>, limit: usize) -> Result<Self, Error> {
        let rows = self.egos();
        let count = match edit {
            Edit::Create { .. } => rows.len().checked_add(1).ok_or(Error::Overflow)?,
            Edit::Rename { .. } => rows.len(),
            Edit::Delete { .. } => rows.len().checked_sub(1).ok_or(Error::Stale)?,
        };
        if count > limit {
            return Err(Error::Capacity);
        }
        let budget = self.budget();
        let charge = Budget::hold(budget, inline_bytes::<Revision, Ego>(count)?)?;
        match edit {
            Edit::Create { name, key } => {
                let row = Ego::new_admitted(
                    &name,
                    SecretKey::from_serialized(key.expose_serialized())?,
                    budget,
                )?;
                let retained = (0..count).map(|i| match i.checked_sub(1) {
                    Some(index) => rows[index].retain(),
                    None => row.retain(),
                });
                Self::allocate(retained, next, charge)
            }
            Edit::Rename { index, name } => {
                let key = rows
                    .get(index)
                    .ok_or(Error::Stale)?
                    .key()
                    .try_clone_secret();
                let row = Ego::new_admitted(&name, key, budget)?;
                let retained = rows.iter().enumerate().map(|(i, existing)| {
                    if i == index {
                        row.retain()
                    } else {
                        existing.retain()
                    }
                });
                Self::allocate(retained, next, charge)
            }
            Edit::Delete { index } => {
                if index >= rows.len() {
                    return Err(Error::Stale);
                }
                let retained = (0..count).map(|i| rows[i + usize::from(i >= index)].retain());
                Self::allocate(retained, next, charge)
            }
        }
    }

    fn allocate(
        rows: impl ExactSizeIterator<Item = Ego>,
        number: u64,
        charge: Charge,
    ) -> Result<Self, Error> {
        ThinArc::try_from_header_and_iter(Revision { number, charge }, rows)
            .map(Self)
            .map_err(|_| Error::Capacity)
    }
}

impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("revision", &self.revision())
            .field("egos", &self.egos().len())
            .finish()
    }
}

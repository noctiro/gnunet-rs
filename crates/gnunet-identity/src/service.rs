//! Pure business state. The native owner supplies original-MQ FIFO ordering,
//! subscription cursors, bounded outputs, physical close, and actual persistence.
mod snapshot;

use crate::{ChangeKind, Code, MAX_NAME_BYTES, Mutation, names};
use alloc::{rc::Rc, vec::Vec};
use core::{
    fmt,
    task::{Context, Poll},
};
use gnunet_types::Error;
use snapshot::Edit;
pub use snapshot::{Ego, Snapshot};

/// Explicit process limits. Held historical snapshots share one aggregate budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum committed/staged ego count.
    pub egos: usize,
    /// Maximum normalized name bytes, at most MAX_NAME_BYTES.
    pub name_bytes: usize,
    /// Aggregate bytes of retained snapshot indexes and distinct ego rows.
    pub snapshot_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            egos: 256,
            name_bytes: 1024,
            snapshot_bytes: 4 * 1024 * 1024,
        }
    }
}
/// Immutable process-domain transaction token. It is never a wire request ID or
/// a secret-derived identifier and cannot be forged outside this module.
#[derive(Clone)]
pub struct Transaction {
    domain: Rc<()>,
    serial: u64,
}
impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("serial", &self.serial)
            .finish_non_exhaustive()
    }
}
impl PartialEq for Transaction {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain) && self.serial == other.serial
    }
}
impl Eq for Transaction {}
/// Result of pure mutation preparation.
#[derive(Debug)]
pub enum Decision {
    /// Actual business rejection, with no staged or persisted change.
    Immediate(Code),
    /// Fully prepared immutable after-image and its original transaction token.
    Prepared(Transaction),
}
enum Plan<'a> {
    Edit(Edit<'a>),
    Rejected(Code),
}
struct Staged {
    transaction: Transaction,
    before: Snapshot,
    after: Snapshot,
    kind: ChangeKind,
    before_index: Option<usize>,
    after_index: Option<usize>,
    queued: bool,
}
/// Borrowed staged after-image and exact affected rows. A persistence worker
/// can retain the immutable snapshot while writing the proposed inventory.
pub struct StageView<'a> {
    /// Original transaction token.
    pub transaction: &'a Transaction,
    /// Still committed state, available to existing subscribers.
    pub before: &'a Snapshot,
    /// Proposed complete durable state.
    pub after: &'a Snapshot,
    /// The mutation being staged.
    pub kind: ChangeKind,
    /// Affected old row, absent for create.
    pub before_index: Option<usize>,
    /// Affected new row, absent for delete.
    pub after_index: Option<usize>,
    /// Whether the provider reported actual admission to its original worker.
    pub queued: bool,
}
/// A completed durable inventory change. Cloned snapshots share their owners.
#[derive(Clone, Debug)]
pub struct Change {
    /// Inventory before the actual commit.
    pub before: Snapshot,
    /// Inventory after the actual commit.
    pub after: Snapshot,
    /// Committed mutation kind.
    pub kind: ChangeKind,
    /// Affected old row, absent for create.
    pub before_index: Option<usize>,
    /// Affected new row, absent for delete.
    pub after_index: Option<usize>,
}
/// One bounded canonical inventory and at most one globally staged mutation.
/// No socket, filesystem, clock, executor, observer queue, or private-key hash.
pub struct Core {
    limits: Limits,
    current: Snapshot,
    pending: Option<Staged>,
    domain: Rc<()>,
    next: u64,
    unknown: bool,
}
impl Core {
    /// Load a validated durable inventory. Names must already be canonical and
    /// unique; its process revision starts at zero independently of disk epochs.
    pub fn new(limits: Limits, egos: Vec<Ego>) -> Result<Self, Error> {
        if limits.name_bytes > MAX_NAME_BYTES || egos.len() > limits.egos {
            return Err(Error::InvalidInput);
        }
        for row in &egos {
            if names::normalize(row.name(), limits.name_bytes)?.as_ref() != row.name() {
                return Err(Error::InvalidInput);
            }
        }
        let mut names = Vec::new();
        names
            .try_reserve_exact(egos.len())
            .map_err(|_| Error::Capacity)?;
        names.extend(egos.iter().map(Ego::name));
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::Conflict);
        }
        drop(names);
        let current = Snapshot::initial(egos, limits.snapshot_bytes)?;
        Ok(Self {
            limits,
            current,
            pending: None,
            domain: Rc::new(()),
            next: 1,
            unknown: false,
        })
    }
    /// Retain an immutable snapshot for a bounded initialization/output cursor.
    /// After OutcomeUnknown the native owner must close clients and stop serving
    /// this inventory until actual durable recovery creates a new Core instance.
    pub fn snapshot(&self) -> Snapshot {
        self.current.clone()
    }

    /// Bytes held by live snapshot indexes and distinct ego rows, including
    /// revisions retained by callers. Sample before attempting a mutation.
    pub fn retained_snapshot_bytes(&self) -> usize {
        self.current.retained_bytes()
    }

    /// Wait until fewer bytes are retained than at a failed mutation attempt.
    /// A pending poll installs the sole owner's waker. A release on another
    /// thread is either reflected in this result or wakes that owner. Callers
    /// retry the mutation to determine whether the released space is enough.
    pub fn poll_snapshot_release(&mut self, cx: &Context<'_>, retained: usize) -> Poll<()> {
        self.current.set_release_waker(Some(cx.waker()));
        if self.retained_snapshot_bytes() < retained {
            self.clear_snapshot_release_waker();
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    /// Cancel the sole snapshot release watch when no mutation is waiting.
    pub fn clear_snapshot_release_waker(&mut self) {
        self.current.set_release_waker(None);
    }

    /// Inspect the sole prepared mutation without copying any secret or name.
    pub fn staged(&self) -> Option<StageView<'_>> {
        self.pending.as_ref().map(|s| StageView {
            transaction: &s.transaction,
            before: &s.before,
            after: &s.after,
            kind: s.kind,
            before_index: s.before_index,
            after_index: s.after_index,
            queued: s.queued,
        })
    }
    fn live(&self) -> Result<(), Error> {
        if self.unknown {
            Err(Error::OutcomeUnknown)
        } else {
            Ok(())
        }
    }
    fn checked(&self, transaction: &Transaction) -> Result<&Staged, Error> {
        self.live()?;
        self.pending
            .as_ref()
            .filter(|s| s.transaction == *transaction)
            .ok_or(Error::Stale)
    }
    /// Exact lookup follows the service's bytewise ASCII-insensitive C-locale
    /// strcasecmp. Suffix lookup is case sensitive, longest, and dot-boundary
    /// aware. Lookup requests are not normalized by the official service.
    pub fn lookup(&self, name: &[u8], suffix: bool) -> Result<Option<usize>, Error> {
        self.live()?;
        names::lookup(name, suffix, self.current.egos().iter().map(Ego::name))
    }
    /// Normalize a mutation and prepare its complete after-image. Capacity or
    /// an existing transaction is backpressure, never a fabricated success.
    pub fn begin(&mut self, mutation: Mutation<'_>) -> Result<Decision, Error> {
        self.live()?;
        if self.pending.is_some() {
            return Err(Error::WouldBlock);
        }
        let edit = match self.plan_edit(mutation) {
            Ok(Plan::Edit(edit)) => edit,
            Ok(Plan::Rejected(code)) => return Ok(Decision::Immediate(code)),
            Err(Error::InvalidInput | Error::TooLarge) => {
                return Ok(Decision::Immediate(Code::INVALID));
            }
            Err(e) => return Err(e),
        };
        let revision = self
            .current
            .revision()
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let next = self.next.checked_add(1).ok_or(Error::Overflow)?;
        let affected = edit.affected();
        let after = self.current.revised(revision, edit, self.limits.egos)?;
        let transaction = Transaction {
            domain: Rc::clone(&self.domain),
            serial: self.next,
        };
        self.pending = Some(Staged {
            transaction: transaction.clone(),
            before: self.current.clone(),
            after,
            kind: affected.kind,
            before_index: affected.before,
            after_index: affected.after,
            queued: false,
        });
        self.next = next;
        Ok(Decision::Prepared(transaction))
    }
    fn plan_edit<'a>(&self, mutation: Mutation<'a>) -> Result<Plan<'a>, Error> {
        let maximum = self.limits.name_bytes;
        let find = |name: &[u8]| {
            self.current
                .egos()
                .iter()
                .position(|ego| ego.name() == name)
        };
        let edit = match mutation {
            Mutation::Create { name, key } => {
                let name = names::normalize(name, maximum)?;
                if find(&name).is_some() {
                    return Ok(Plan::Rejected(Code::NAME_CONFLICT));
                }
                Edit::Create { name, key }
            }
            Mutation::Rename { old, new } => {
                let name = names::normalize(new, maximum)?;
                let old = names::normalize(old, maximum)?;
                if find(&name).is_some() {
                    return Ok(Plan::Rejected(Code::NAME_CONFLICT));
                }
                let Some(index) = find(&old) else {
                    return Ok(Plan::Rejected(Code::NOT_FOUND));
                };
                Edit::Rename { index, name }
            }
            Mutation::Delete { name } => {
                let name = names::normalize(name, maximum)?;
                let Some(index) = find(&name) else {
                    return Ok(Plan::Rejected(Code::NOT_FOUND));
                };
                Edit::Delete { index }
            }
        };
        Ok(Plan::Edit(edit))
    }
    /// Record actual worker admission. Calling this is not a persistence receipt.
    pub fn queued(&mut self, transaction: &Transaction) -> Result<(), Error> {
        if self.checked(transaction)?.queued {
            return Err(Error::Replay);
        }
        if let Some(s) = self.pending.as_mut() {
            s.queued = true;
        }
        Ok(())
    }
    /// Consume the original provider's actual durable completion, then publish
    /// the prepared state. This swaps preallocated state and allocates nothing.
    pub fn commit(&mut self, transaction: &Transaction) -> Result<Change, Error> {
        if !self.checked(transaction)?.queued {
            return Err(Error::NotReady);
        }
        let s = self.pending.take().ok_or(Error::Stale)?;
        self.current = s.after.clone();
        Ok(Change {
            before: s.before,
            after: s.after,
            kind: s.kind,
            before_index: s.before_index,
            after_index: s.after_index,
        })
    }
    /// Settle an actual known pre-publication failure. The backend must prove
    /// that replacement did not happen; a transport timeout alone cannot do so.
    pub fn abort(&mut self, transaction: &Transaction, code: Code) -> Result<Code, Error> {
        self.checked(transaction)?;
        if code == Code::NONE {
            return Err(Error::InvalidInput);
        }
        self.pending.take().ok_or(Error::Stale)?;
        Ok(code)
    }
    /// Latch an indeterminate admitted storage outcome. The native owner must
    /// physically close all peers and recover durable state in a new instance;
    /// no old transaction replay or guessed rollback is permitted.
    pub fn unknown(&mut self, transaction: &Transaction) -> Result<(), Error> {
        if !self.checked(transaction)?.queued {
            return Err(Error::NotReady);
        }
        self.unknown = true;
        self.pending.take().ok_or(Error::Stale)?;
        Ok(())
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.clear_snapshot_release_waker();
    }
}

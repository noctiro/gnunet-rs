//! One fenced snapshot, explicit publication certainty and managed origins.
#[cfg(test)]
use super::Record;
use gnunet_eddsa::EddsaPublicKey;
use gnunet_peerstore::{Filter, Record as WireRecord, Row, Storage};
use gnunet_transport::{PeerId, monotime::Span, own::CommitOutcome, own_wire};
use gnunet_types::Error;
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::{
    io::{self, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_RECORDS: usize = 4096;
const MAX_BYTES: usize = 4 * 1024 * 1024;
const HEADER: usize = 32;
// Private storage overhead per row: sequence and origin tag.
const ROW_METADATA_BYTES: usize = size_of::<u64>() + size_of::<u32>();
const OWNER_FILE: &str = ".gnunet-peerstore-owner.lock";
const TEMP_PREFIX: &str = ".gnunet-peerstore-tmp-";
const TCP_REPLAY_SUBSYSTEM: &[u8] = b"transport_tcp_communicator";

/// Independent verification policies for local managed HELLOs and remote hints.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HelloProfiles {
    /// Local producer's HELLO policy, also used when reopening managed records.
    pub managed: gnunet_hello::SignatureProfile,
    /// Remote HELLO discovery policy; it does not authorize local key derivation.
    pub discovery: gnunet_hello::SignatureProfile,
}
impl Default for HelloProfiles {
    fn default() -> Self {
        Self {
            managed: gnunet_hello::SignatureProfile::Gnunet029,
            discovery: gnunet_hello::SignatureProfile::Gnunet029,
        }
    }
}

/// Reserved managed storage is unavailable to generic public STORE traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManagedQuota {
    records: usize,
    bytes: usize,
}
impl ManagedQuota {
    /// Reserve space for complete PEERSTORE records and their journal metadata.
    /// Include any aggregate HELLO in both the count and the total wire bytes.
    ///
    /// # Errors
    /// Returns `Capacity` if the encoded storage size cannot fit a `usize`.
    pub fn for_wire_bytes(records: usize, wire_bytes: usize) -> Result<Self, Error> {
        let bytes = records
            .checked_mul(ROW_METADATA_BYTES)
            .and_then(|metadata| wire_bytes.checked_add(metadata))
            .ok_or(Error::Capacity)?;
        Ok(Self { records, bytes })
    }
}

/// Borrowed verified-producer input. The backend independently verifies the
/// original canonical purpose29 value against its expected peer.
pub struct ManagedAddress<'a> {
    /// Canonical public value, including its final NUL.
    pub value: &'a [u8],
    /// Original unsigned cache expiry; zero/tiny forecasts are not inflated.
    pub expiry: u64,
}

/// Actual native failure retained beside its original transaction result.
#[derive(Debug)]
pub struct JournalFailure {
    /// Native publication/recovery stage where the refusal was observed.
    pub stage: &'static str,
    /// Pure classification returned to the caller's lifecycle state machine.
    pub classification: Error,
    /// Original OS error, including its original kind/raw errno when available.
    pub io: Option<io::Error>,
    /// Independent owned-stage cleanup error, without replacing the original.
    pub cleanup: Option<io::Error>,
}
impl JournalFailure {
    fn protocol(stage: &'static str, classification: Error) -> Self {
        Self {
            stage,
            classification,
            io: None,
            cleanup: None,
        }
    }
    fn io(stage: &'static str, error: io::Error) -> Self {
        Self {
            stage,
            classification: Error::Storage,
            io: Some(error),
            cleanup: None,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Origin {
    Public = 0,
    Address = 1,
    Hello = 2,
}
#[cfg(test)]
impl Record {
    fn as_wire(&self) -> WireRecord<'_> {
        WireRecord {
            peer: self.peer.0,
            subsystem: Some(&self.subsystem),
            key: Some(&self.key),
            value: &self.value,
            expiry: self.expiry,
        }
    }
}

#[derive(Clone)]
struct Id {
    scope: Arc<()>,
    serial: u64,
}
impl PartialEq for Id {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope) && self.serial == other.serial
    }
}
impl Eq for Id {}

/// Original explicit transaction handle. It retains the physical writer fence
/// even if its Journal is dropped; another owner cannot silently supersede it.
#[must_use = "Retain the original transaction through its known outcome or explicit recovery."]
pub struct Transaction {
    id: Id,
    _authority: Arc<Authority>,
    outcome: Option<CommitOutcome>,
    failure: Option<JournalFailure>,
    recovery_failure: Option<JournalFailure>,
}
impl Transaction {
    /// A diagnostic number; it is not a wire id or reconstructed authority.
    pub fn number(&self) -> u64 {
        self.id.serial
    }
    /// Last actual certainty; None means prepared without publication I/O.
    pub fn outcome(&self) -> Option<CommitOutcome> {
        self.outcome
    }
    /// Original actual failure is retained across later recovery attempts.
    pub fn failure(&self) -> Option<&JournalFailure> {
        self.failure.as_ref()
    }
    /// Move the original cause to its supervising owner without copying or
    /// reconstructing an OS error. Recovery normally retains it until known.
    pub fn take_failure(&mut self) -> Option<JournalFailure> {
        self.failure.take()
    }
    /// Latest recovery refusal, independently from the original failure.
    pub fn recovery_failure(&self) -> Option<&JournalFailure> {
        self.recovery_failure.as_ref()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Prepared,
    Unknown,
}

enum Current<'a> {
    Predecessor,
    Candidate(&'a Temporary),
    Different,
}

struct Pending {
    id: Id,
    candidate: Candidate,
    phase: Phase,
    temporary: Option<Temporary>,
    renamed: bool,
}
impl Pending {
    fn predecessor_present(&self, current: Current<'_>) -> Result<bool, JournalFailure> {
        if !matches!(current, Current::Predecessor) {
            return Ok(false);
        }
        self.temporary.as_ref().map_or(Ok(false), |temporary| {
            temporary
                .present()
                .map_err(|cause| JournalFailure::io("recovery-stage-name", cause))
        })
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Eq, PartialEq)]
enum TestStep {
    BeforeRename,
    AfterRename,
}

/// One synchronous fenced writer. Unknown publication retains the original
/// candidate/predecessor and blocks all writes/timestamp reservations.
/// Public IPC values stay ordinary GNUnet records; origin tags exist only on disk.
pub struct Journal {
    hello_profiles: HelloProfiles,
    path: PathBuf,
    authority: Arc<Authority>,
    scope: Arc<()>,
    snapshot: Snapshot,
    published_inode: Option<Inode>,
    commits: u64,
    cache_failures: u64,
    last_transaction: u64,
    pending: Option<Pending>,
    quota: Option<ManagedQuota>,
    deferred: Option<Transaction>,
    authority_lost: bool,
    #[cfg(test)]
    test_hook: Option<fn(&Journal, TestStep) -> io::Result<()>>,
}
impl Journal {
    /// Open the current Rust snapshot format under a real cross-process file
    /// lock. Old/future/corrupt formats are rejected without being overwritten.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open_with_profiles(path, HelloProfiles::default())
    }
    /// Open with separate local-managed and remote-discovery HELLO policies.
    /// There is no alternate-profile fallback or on-disk profile migration.
    pub fn open_with_profiles(
        path: impl AsRef<Path>,
        hello_profiles: HelloProfiles,
    ) -> Result<Self, Error> {
        let requested = path.as_ref();
        let name = requested.file_name().ok_or(Error::InvalidInput)?;
        if name
            .as_encoded_bytes()
            .eq_ignore_ascii_case(OWNER_FILE.as_bytes())
            || name
                .as_encoded_bytes()
                .get(..TEMP_PREFIX.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(TEMP_PREFIX.as_bytes()))
        {
            return Err(Error::InvalidInput);
        }
        let parent = requested
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let authority =
            Arc::new(Authority::open(parent).map_err(|failure| failure.classification)?);
        let path = authority.parent.join(name);
        let (snapshot, published_inode) = match authority
            .read_snapshot(name)
            .map_err(|failure| failure.classification)?
        {
            Some((raw, identity)) => (
                decode_snapshot(raw, hello_profiles.managed)?,
                Some(identity),
            ),
            None => (Snapshot::empty()?, None),
        };
        authority.verify().map_err(|f| f.classification)?;
        Ok(Self {
            hello_profiles,
            path,
            authority,
            scope: Arc::new(()),
            snapshot,
            published_inode,
            commits: 0,
            cache_failures: 0,
            last_transaction: 0,
            pending: None,
            quota: None,
            deferred: None,
            authority_lost: false,
            #[cfg(test)]
            test_hook: None,
        })
    }
    /// Immutable HELLO policies selected when the original writer was opened.
    pub fn hello_profiles(&self) -> HelloProfiles {
        self.hello_profiles
    }
    /// Append a public record unless an exact public copy is already present.
    /// Matching managed data does not suppress a public import.
    ///
    /// # Errors
    ///
    /// Returns a validation, capacity, or storage error. Uncertain publication
    /// retains its original transaction until recovery.
    pub fn store_public_if_absent(&mut self, record: WireRecord<'_>) -> Result<bool, Error> {
        self.verify_ready()?;
        if self
            .snapshot
            .after(0)
            .any(|row| row.origin() == Origin::Public && row.record() == record)
        {
            return Ok(false);
        }
        self.store_public(record, false)?;
        Ok(true)
    }
    fn records(&self) -> impl Iterator<Item = WireRecord<'_>> {
        self.committed_after(0).map(|row| row.record)
    }
    /// Highest committed row sequence, retained through expiry and restart.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.snapshot.sequence
    }
    /// Borrow committed live rows after a known watermark in sequence order.
    /// Dispatch external commit notifications before another write can replace
    /// those rows. Prepared and unresolved candidates are never visible here.
    pub fn committed_after(&self, sequence: u64) -> impl Iterator<Item = Row<'_>> {
        self.snapshot.after(sequence).map(Entry::row)
    }
    /// Native directory-barrier capability, separately from file sync and
    /// transaction certainty. Windows explicitly reports Unavailable.
    pub fn directory_sync(&self) -> gnunet_native::DirectorySync {
        self.authority.barrier
    }
    /// Number of completed original snapshot transactions.
    pub fn commits(&self) -> u64 {
        self.commits
    }
    /// Current persisted snapshot generation, including commits made before open.
    pub(crate) fn generation(&self) -> u64 {
        self.snapshot.generation()
    }
    /// Actual retained timestamp highwater, including unused reservation gaps.
    pub fn highwater(&self) -> u64 {
        self.snapshot.highwater
    }
    /// An unresolved prepared/unknown operation blocks fresh writes.
    pub fn transaction_pending(&self) -> bool {
        self.pending.is_some()
    }
    /// A detected physical-directory/fence loss never becomes a fresh authority.
    pub fn authority_lost(&self) -> bool {
        self.authority_lost
    }
    fn verify_authority(&mut self) -> Result<(), JournalFailure> {
        if self.authority_lost {
            return Err(JournalFailure::protocol(
                "retired-authority",
                Error::Conflict,
            ));
        }
        if let Err(failure) = self.authority.verify() {
            self.authority_lost = true;
            return Err(failure);
        }
        Ok(())
    }
    fn can_access(&self) -> Result<(), Error> {
        if self.pending.is_some() {
            return Err(Error::WouldBlock);
        }
        if self.authority_lost {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    /// Check the retained writer fence and absence of an outstanding transaction.
    ///
    /// # Errors
    ///
    /// Refuses access while a transaction is pending or if authority was lost.
    pub fn verify_ready(&mut self) -> Result<(), Error> {
        self.can_access()?;
        self.verify_authority().map_err(|f| f.classification)
    }
    /// Reserve managed capacity before exposing a publisher or public STORE.
    /// Existing records must fit; no record is silently discarded to make room.
    pub fn reserve_managed(&mut self, quota: ManagedQuota) -> Result<(), Error> {
        self.verify_ready()?;
        if quota.records > MAX_RECORDS || quota.bytes > MAX_BYTES - HEADER {
            return Err(Error::Capacity);
        }
        self.snapshot.check_quota(quota)?;
        self.quota = Some(quota);
        Ok(())
    }
    fn prepare(&mut self, candidate: Candidate) -> Result<Transaction, Error> {
        self.can_access()?;
        let serial = self
            .last_transaction
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let id = Id {
            scope: self.scope.clone(),
            serial,
        };
        let transaction = Transaction {
            id: id.clone(),
            _authority: self.authority.clone(),
            outcome: None,
            failure: None,
            recovery_failure: None,
        };
        self.pending = Some(Pending {
            id,
            candidate,
            phase: Phase::Prepared,
            temporary: None,
            renamed: false,
        });
        self.last_transaction = serial;
        Ok(transaction)
    }
    /// Stage a complete replacement of this writer's managed origin partition.
    /// Public/foreign records are retained even if they use the same namespaces.
    pub fn prepare_managed(
        &mut self,
        peer: PeerId,
        addresses: &[ManagedAddress<'_>],
        hello: Option<&[u8]>,
        now: u64,
    ) -> Result<Transaction, Error> {
        self.verify_ready()?;
        let quota = self.quota.ok_or(Error::Unavailable)?;
        if addresses
            .len()
            .checked_add(usize::from(hello.is_some()))
            .ok_or(Error::Capacity)?
            > quota.records
        {
            return Err(Error::Capacity);
        }
        // Bound every borrowed input as a whole before parsing, cryptographic
        // hashing, scratch allocation or cloning any retained public row.
        let mut managed_bytes = 0usize;
        for address in addresses {
            managed_bytes = managed_bytes
                .checked_add(input_record_bytes(
                    address.value.len(),
                    own_wire::SUBSYSTEM.len(),
                    own_wire::KEY.len(),
                )?)
                .ok_or(Error::Capacity)?;
        }
        if let Some(value) = hello {
            managed_bytes = managed_bytes
                .checked_add(input_record_bytes(
                    value.len(),
                    HELLO_SUBSYSTEM.len(),
                    HELLO_KEY.len(),
                )?)
                .ok_or(Error::Capacity)?;
        }
        if managed_bytes > quota.bytes {
            return Err(Error::Capacity);
        }
        let mut additions = Vec::new();
        additions
            .try_reserve_exact(addresses.len() + usize::from(hello.is_some()))
            .map_err(|_| Error::Capacity)?;
        for address in addresses {
            let parsed = own_wire::AddressRecord::parse(address.value)?;
            parsed.verify(EddsaPublicKey::from_bytes(peer.0))?;
            if parsed.generated > self.snapshot.highwater {
                return Err(Error::Replay);
            }
            additions.push(NewRow::new(
                Origin::Address,
                WireRecord {
                    peer: peer.0,
                    subsystem: Some(own_wire::SUBSYSTEM),
                    key: Some(own_wire::KEY),
                    value: address.value,
                    expiry: address.expiry,
                },
            )?);
        }
        if let Some(value) = hello {
            let expiry = validate_hello(peer, value, now, self.hello_profiles.managed)?;
            additions.push(NewRow::new(
                Origin::Hello,
                WireRecord {
                    peer: peer.0,
                    subsystem: Some(HELLO_SUBSYSTEM),
                    key: Some(HELLO_KEY),
                    value,
                    expiry,
                },
            )?);
        }
        let candidate =
            self.snapshot
                .rewrite(|row| row.origin() == Origin::Public, &additions, self.quota)?;
        self.prepare(Candidate::Rows(candidate))
    }
    /// Prepare a monotonic range before any caller may issue its timestamp.
    pub fn prepare_monotime(
        &mut self,
        minimum: u64,
        span: u64,
    ) -> Result<(Transaction, u64, u64), Error> {
        let count = NonZeroU64::new(span).ok_or(Error::InvalidInput)?;
        let (original, span) = self.prepare_monotime_span(minimum, count)?;
        Ok((original, span.first(), span.last()))
    }

    pub(crate) fn prepare_monotime_span(
        &mut self,
        minimum: u64,
        count: NonZeroU64,
    ) -> Result<(Transaction, Span), Error> {
        self.verify_ready()?;
        let first = minimum.max(
            self.snapshot
                .highwater
                .checked_add(1)
                .ok_or(Error::Overflow)?,
        );
        let end = first
            .checked_add(count.get() - 1)
            .filter(|end| *end != u64::MAX)
            .ok_or(Error::Overflow)?;
        let span = Span::checked(first, end)?;
        let candidate = self.snapshot.reserve_timestamp(span.last())?;
        Ok((self.prepare(candidate)?, span))
    }
    /// Commit one finite inclusive timestamp range synchronously.
    /// Unknown stays quarantined and is never reported as a usable range.
    pub fn reserve_monotime(&mut self, minimum: u64, span: u64) -> Result<(u64, u64), Error> {
        let (transaction, first, end) = self.prepare_monotime(minimum, span)?;
        self.commit_or_defer(transaction)?;
        Ok((first, end))
    }
    #[cfg(test)]
    pub(super) fn store(&mut self, record: Record, replace: bool) -> Result<(), Error> {
        Storage::store(self, record.as_wire(), replace).map(|_| ())
    }

    fn store_public(&mut self, record: WireRecord<'_>, replace: bool) -> Result<u64, Error> {
        let input = NewRow::new(Origin::Public, record)?;
        let same_key = |old: &WireRecord<'_>| {
            old.peer == record.peer && old.subsystem == record.subsystem && old.key == record.key
        };
        if let Some(new) = tcp_replay_monotime(record)? {
            for old in self.records().filter(same_key) {
                if tcp_replay_monotime(old)?.is_some_and(|monotime| monotime > new) {
                    return Err(Error::Replay);
                }
            }
        }
        let candidate = self.snapshot.rewrite(
            |row| !replace || !same_key(&row.record()),
            &[input],
            self.quota,
        )?;
        let sequence = candidate.sequence;
        let transaction = self.prepare(Candidate::Rows(candidate))?;
        self.commit_or_defer(transaction)?;
        Ok(sequence)
    }
    pub(crate) fn commit_or_defer(&mut self, mut transaction: Transaction) -> Result<(), Error> {
        match self.commit(&mut transaction) {
            CommitOutcome::Committed => Ok(()),
            CommitOutcome::NotCommitted(cause) => Err(cause),
            CommitOutcome::Unknown(_) => {
                self.deferred = Some(transaction);
                Err(Error::OutcomeUnknown)
            }
        }
    }
    /// Failed attempts to update the foreign-address cache.
    pub const fn cache_failures(&self) -> u64 {
        self.cache_failures
    }

    pub(super) fn record_cache_failure(&mut self) {
        self.cache_failures = self.cache_failures.saturating_add(1);
    }

    pub(crate) const fn has_deferred(&self) -> bool {
        self.deferred.is_some()
    }

    /// Transfer the actual original unknown handle retained by a synchronous
    /// convenience call. This never reconstructs a transaction or adopts a new
    /// authority. Fresh writes remain blocked until that original is recovered.
    pub fn take_deferred(&mut self) -> Option<Transaction> {
        self.deferred.take()
    }
    fn matches(&self, transaction: &Transaction) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.id == transaction.id)
            && Arc::ptr_eq(&self.authority, &transaction._authority)
    }
    fn not_committed_stage(
        &mut self,
        transaction: &mut Transaction,
        mut temporary: Temporary,
        mut failure: JournalFailure,
    ) -> CommitOutcome {
        failure.cleanup = temporary.discard().err();
        self.not_committed(transaction, failure)
    }
    fn not_committed(
        &mut self,
        transaction: &mut Transaction,
        mut failure: JournalFailure,
    ) -> CommitOutcome {
        if let Some(mut pending) = self.pending.take()
            && let Some(mut temporary) = pending.temporary.take()
        {
            failure.cleanup = temporary.discard().err();
        }
        let outcome = CommitOutcome::NotCommitted(failure.classification);
        if transaction.failure.is_none() {
            transaction.failure = Some(failure);
        } else {
            transaction.recovery_failure = Some(failure);
        }
        self.pending = None;
        transaction.outcome = Some(outcome);
        outcome
    }
    fn unknown(&mut self, transaction: &mut Transaction, failure: JournalFailure) -> CommitOutcome {
        let outcome = CommitOutcome::Unknown(failure.classification);
        if transaction.failure.is_none() {
            transaction.failure = Some(failure);
        } else {
            transaction.recovery_failure = Some(failure);
        }
        if let Some(p) = self.pending.as_mut() {
            p.phase = Phase::Unknown;
        }
        transaction.outcome = Some(outcome);
        outcome
    }
    fn committed(&mut self, transaction: &mut Transaction) -> CommitOutcome {
        let Some(pending) = self.pending.take() else {
            return CommitOutcome::Unknown(Error::Stale);
        };
        let Some(commits) = self.commits.checked_add(1) else {
            self.pending = Some(pending);
            return self.unknown(
                transaction,
                JournalFailure::protocol("commit-counter", Error::Overflow),
            );
        };
        self.published_inode = pending.temporary.as_ref().map(|temporary| temporary.inode);
        pending.candidate.publish(&mut self.snapshot);
        self.commits = commits;
        transaction.outcome = Some(CommitOutcome::Committed);
        CommitOutcome::Committed
    }
    /// Cancel this exact prepared original before any publication I/O starts.
    /// Unknown can only be resolved by recovery; abort never assumes rollback.
    pub fn abort_prepared(
        &mut self,
        transaction: &mut Transaction,
    ) -> Result<CommitOutcome, Error> {
        if !self.matches(transaction) {
            return Err(Error::Stale);
        }
        let pending = self.pending.as_ref().ok_or(Error::Stale)?;
        if pending.phase == Phase::Unknown
            || matches!(transaction.outcome, Some(CommitOutcome::Unknown(_)))
        {
            return Err(Error::OutcomeUnknown);
        }
        if pending.phase != Phase::Prepared
            || transaction.outcome.is_some()
            || pending.temporary.is_some()
        {
            return Err(Error::Conflict);
        }
        Ok(self.not_committed(
            transaction,
            JournalFailure::protocol("prepared-abort", Error::Cancelled),
        ))
    }
    /// Attempt one prepared original. Committed requires file sync, rename,
    /// parent sync, exact readback and the retained physical-authority checks.
    pub fn commit(&mut self, transaction: &mut Transaction) -> CommitOutcome {
        if !self.matches(transaction) || transaction.outcome.is_some() {
            return CommitOutcome::NotCommitted(Error::Stale);
        }
        if self.commits == u64::MAX {
            return self.not_committed(
                transaction,
                JournalFailure::protocol("commit-counter", Error::Overflow),
            );
        }
        if let Err(f) = self.verify_authority() {
            return self.not_committed(transaction, f);
        }
        let current = match self.observe_current(None) {
            Ok(current) => current,
            Err(failure) => return self.not_committed(transaction, failure),
        };
        if !matches!(current, Current::Predecessor) {
            return self.not_committed(
                transaction,
                JournalFailure::protocol("changed-predecessor", Error::Conflict),
            );
        }
        let mut temporary = match Temporary::create(self.authority.clone()) {
            Ok(t) => t,
            Err(f) => return self.not_committed(transaction, f),
        };
        let Some(pending) = self.pending.as_ref() else {
            return self.not_committed(
                transaction,
                JournalFailure::protocol("missing-original", Error::Stale),
            );
        };
        let write = pending
            .candidate
            .parts(&self.snapshot)
            .into_iter()
            .try_for_each(|bytes| write_original(&mut temporary.file, bytes));
        if let Err(e) = write {
            return self.not_committed_stage(
                transaction,
                temporary,
                JournalFailure::io("write", e),
            );
        }
        if let Err(e) = temporary.file.sync_all() {
            return self.not_committed_stage(
                transaction,
                temporary,
                JournalFailure::io("file-sync", e),
            );
        }
        if let Err(f) = self.verify_authority() {
            return self.not_committed_stage(transaction, temporary, f);
        }
        let Some(pending) = self.pending.as_mut() else {
            return self.not_committed(
                transaction,
                JournalFailure::protocol("missing-original", Error::Stale),
            );
        };
        pending.temporary = Some(temporary);
        pending.phase = Phase::Unknown;
        #[cfg(test)]
        if let Some(hook) = self.test_hook
            && let Err(error) = hook(self, TestStep::BeforeRename)
        {
            return self
                .not_committed(transaction, JournalFailure::io("test-before-rename", error));
        }
        let Some(rename) = self
            .pending
            .as_ref()
            .and_then(|pending| pending.temporary.as_ref())
            .map(|temporary| temporary.publish(self.path.file_name().unwrap_or_default()))
        else {
            return self.unknown(
                transaction,
                JournalFailure::protocol("missing-file", Error::Stale),
            );
        };
        if let Err(error) = rename {
            return self.unknown(transaction, JournalFailure::io("rename", error));
        }
        let Some(pending) = self.pending.as_mut() else {
            return self.unknown(
                transaction,
                JournalFailure::protocol("missing-original", Error::Stale),
            );
        };
        pending.renamed = true;
        #[cfg(test)]
        if let Some(hook) = self.test_hook
            && let Err(error) = hook(self, TestStep::AfterRename)
        {
            return self.unknown(transaction, JournalFailure::io("test-after-rename", error));
        }
        if let Err(f) = self.finish_candidate() {
            return self.unknown(transaction, f);
        }
        self.committed(transaction)
    }
    fn observe_current<'a>(
        &self,
        candidate: Option<(&'a Temporary, &Candidate)>,
    ) -> Result<Current<'a>, JournalFailure> {
        let name = self
            .path
            .file_name()
            .ok_or_else(|| JournalFailure::protocol("missing-filename", Error::InvalidInput))?;
        let current = self.authority.readback(name, |inode| {
            if let Some((temporary, candidate)) = candidate
                && inode == temporary.inode
            {
                Some((
                    Current::Candidate(temporary),
                    candidate.parts(&self.snapshot),
                ))
            } else if self.published_inode == Some(inode) {
                // The committed snapshot is immutable while a candidate is pending.
                Some((Current::Predecessor, [self.snapshot.bytes(), &[]]))
            } else {
                None
            }
        })?;
        Ok(match current {
            Readback::Missing if self.published_inode.is_none() => Current::Predecessor,
            Readback::Exact(current) => current,
            Readback::Missing | Readback::Different => Current::Different,
        })
    }
    fn finish_candidate(&mut self) -> Result<(), JournalFailure> {
        self.verify_authority()?;
        self.authority.sync()?;
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| JournalFailure::protocol("missing-original", Error::Stale))?;
        let temporary = pending
            .temporary
            .as_ref()
            .ok_or_else(|| JournalFailure::protocol("missing-file", Error::Stale))?;
        if !matches!(
            self.observe_current(Some((temporary, &pending.candidate)))?,
            Current::Candidate(_)
        ) {
            return Err(JournalFailure::protocol(
                "candidate-readback",
                Error::Conflict,
            ));
        }
        self.verify_authority()
    }
    /// Recover only this original candidate. A renamed candidate with unexpected
    /// predecessor/other bytes remains Unknown; no new write/sign is attempted.
    pub fn recover(&mut self, transaction: &mut Transaction) -> CommitOutcome {
        if !self.matches(transaction)
            || !matches!(transaction.outcome, Some(CommitOutcome::Unknown(_)))
        {
            return CommitOutcome::NotCommitted(Error::Stale);
        }
        if let Err(f) = self.verify_authority() {
            return self.unknown(transaction, f);
        }
        let Some(pending) = self.pending.as_ref() else {
            return self.unknown(
                transaction,
                JournalFailure::protocol("missing-original", Error::Stale),
            );
        };
        let candidate = pending
            .temporary
            .as_ref()
            .map(|temporary| (temporary, &pending.candidate));
        let current = match self.observe_current(candidate) {
            Ok(current) => current,
            Err(f) => return self.unknown(transaction, f),
        };
        if let Current::Candidate(temporary) = current {
            if let Err(e) = temporary.file.sync_all() {
                return self.unknown(transaction, JournalFailure::io("recovery-file-sync", e));
            }
            if let Err(f) = self.finish_candidate() {
                return self.unknown(transaction, f);
            }
            return self.committed(transaction);
        }
        let renamed = pending.renamed;
        let predecessor_matches = match pending.predecessor_present(current) {
            Ok(value) => value,
            Err(failure) => return self.unknown(transaction, failure),
        };
        if !renamed && predecessor_matches {
            if let Err(failure) = self.authority.sync() {
                return self.unknown(transaction, failure);
            }
            let current = match self.observe_current(None) {
                Ok(current) => current,
                Err(failure) => return self.unknown(transaction, failure),
            };
            let unchanged = match pending.predecessor_present(current) {
                Ok(value) => value,
                Err(failure) => return self.unknown(transaction, failure),
            };
            if !unchanged {
                return self.unknown(
                    transaction,
                    JournalFailure::protocol("changed-recovery-predecessor", Error::Conflict),
                );
            }
            if let Err(f) = self.verify_authority() {
                return self.unknown(transaction, f);
            }
            return self.not_committed(
                transaction,
                JournalFailure::protocol("unchanged-predecessor", Error::Storage),
            );
        }
        self.unknown(
            transaction,
            JournalFailure::protocol("unresolved-bytes", Error::Conflict),
        )
    }
    /// No syscall worker survives these synchronous calls. Quiescence is
    /// independent of whether an Unknown outcome has been resolved.
    pub fn io_quiescent(&self, transaction: &Transaction) -> bool {
        Arc::ptr_eq(&self.authority, &transaction._authority)
    }
}

impl Storage for Journal {
    fn store(&mut self, record: WireRecord<'_>, replace: bool) -> Result<u64, Error> {
        self.verify_ready()?;
        self.store_public(record, replace)
    }

    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error> {
        self.can_access()?;
        Ok(self
            .committed_after(after)
            .find(|row| filter.matches(row.record)))
    }

    fn expire(&mut self, now: u64) -> Result<u64, Error> {
        self.can_access()?;
        let live = |row: Entry<'_>| row.expiry() >= now;
        if self.snapshot.after(0).all(live) {
            return Ok(0);
        }
        self.verify_ready()?;
        let candidate = self.snapshot.rewrite(live, &[], self.quota)?;
        let expired = (self.snapshot.len() - candidate.len()) as u64;
        let transaction = self.prepare(Candidate::Rows(candidate))?;
        self.commit_or_defer(transaction)?;
        Ok(expired)
    }
}

fn tcp_replay_monotime(record: WireRecord<'_>) -> Result<Option<u64>, Error> {
    if record.subsystem != Some(TCP_REPLAY_SUBSYSTEM) {
        return Ok(None);
    }
    // Official TCP stores monotimes forever; allowing a finite replacement
    // would let expiry forget the replay floor.
    if record.expiry != u64::MAX {
        return Err(Error::InvalidInput);
    }
    let bytes = record.value.try_into().map_err(|_| Error::Malformed)?;
    Ok(Some(u64::from_be_bytes(bytes)))
}

fn allocate_sequence(last: &mut u64) -> Result<NonZeroU64, Error> {
    let sequence = last
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(Error::Overflow)?;
    *last = sequence.get();
    Ok(sequence)
}

mod codec;
mod fence;
use codec::{
    Candidate, Entry, NewRow, Snapshot, decode_snapshot, input_record_bytes, validate_hello,
};
use fence::{Authority, Inode, Readback, Temporary};
#[cfg(test)]
mod tests;

fn write_original(file: &mut std::fs::File, bytes: &[u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let count = file.write(&bytes[offset..])?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        offset += count;
    }
    Ok(())
}

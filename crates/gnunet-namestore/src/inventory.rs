//! Bounded immutable authority inventory and original provider transactions.
mod budget;
mod image;
mod labels;
mod read;
mod retire;
mod store;
pub(crate) use budget::{Budget, Lease, Shared};
use image::{ImageRows, RowIndex};
use labels::LabelScratch;
pub(crate) use read::SnapshotCursor;

use crate::{
    Code, Filter, MAX_LABEL_BYTES, MAX_RECORDS, RecordData, RecordFlags, RecordType, SecretKey,
    SecretKeyView, ZoneKey,
    policy::{ReadPolicy, RecordView},
};
use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::{alloc::Layout, fmt, mem, num::NonZeroU64};
use gnunet_gnsrecord::{RecordEncoding, RecordSet, validate_authoritative_iter};
use gnunet_types::Error;
use gnunet_wire::official::namestore::Records;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
/// Explicit allocated-core resources. Historical snapshots and owned query
/// payloads share retained_bytes; no key hash or ambient cache is introduced.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum current authority labels, across all zones, representable as a u32.
    pub rows: usize,
    /// Maximum distinct zones in a committed inventory.
    pub zones: usize,
    /// Maximum canonical label bytes, at most255.
    pub label_bytes: usize,
    /// Maximum raw decomposed label input before allocating NFC scratch.
    pub label_input_bytes: usize,
    /// Maximum advisory hint bytes, excluding NUL.
    pub hint_bytes: usize,
    /// Maximum records retained per set, leaving one possible tombstone slot.
    pub records_per_set: usize,
    /// Maximum serialized bytes in one stored set/reply, at most65535.
    pub record_bytes: usize,
    /// Maximum whole label replacements in one atomic/non-atomic frame.
    pub batch: usize,
    /// Maximum accounted current after-image bytes (including opaque owners).
    pub image_bytes: usize,
    /// Shared aggregate current/staged/history/query/change memory ceiling.
    pub retained_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            rows: 1024,
            zones: 256,
            label_bytes: 255,
            label_input_bytes: 1024,
            hint_bytes: 4096,
            records_per_set: 256,
            record_bytes: 65535,
            batch: 256,
            image_bytes: 4 * 1024 * 1024,
            retained_bytes: 16 * 1024 * 1024,
        }
    }
}
impl Limits {
    /// Validate the inventory's resource bounds before opening a store.
    pub fn validate(self) -> Result<(), Error> {
        if self.rows == 0
            || u32::try_from(self.rows).is_err()
            || self.zones == 0
            || self.zones > self.rows
            || self.label_bytes > MAX_LABEL_BYTES
            || self.label_input_bytes < self.label_bytes
            || self.label_input_bytes > 65530
            || self.hint_bytes > 65534
            || self.records_per_set == 0
            || self.records_per_set >= MAX_RECORDS
            || self.record_bytes > 65535
            || self.batch == 0
            || self.batch > 4095
            || self.image_bytes == 0
            || self.retained_bytes < self.image_bytes
        {
            return Err(Error::InvalidInput);
        }
        self.rows
            .checked_mul(mem::size_of::<Row>())
            .ok_or(Error::Overflow)?;
        Ok(())
    }
}
/// Shared opaque private authority owner. Clone retains a reference and never
/// copies secret bytes; matching is fixed-length constant-time comparison.
#[derive(Clone)]
pub struct Zone(Shared<SecretKey>);
impl Zone {
    /// Transfer explicit caller-owned private material into one zeroizing owner.
    #[must_use]
    pub fn new(key: SecretKey) -> Self {
        Self(Shared::new(key))
    }
    pub(crate) fn from_view(key: SecretKeyView<'_>) -> Result<Self, Error> {
        Ok(Self::new(SecretKey::from_serialized(
            key.expose_serialized(),
        )?))
    }
    /// Explicit sensitive borrow for actual IPC/persistence; never an identifier.
    #[must_use]
    pub fn secret(&self) -> &SecretKey {
        &self.0
    }
    /// Borrow the exact structural private serialization.
    pub fn view(&self) -> Result<SecretKeyView<'_>, Error> {
        self.0.view()
    }
    pub(crate) fn same(&self, other: &Self) -> bool {
        Shared::ptr_eq(&self.0, &other.0) || self.0.constant_time_eq(&other.0)
    }
    fn matches(&self, key: SecretKeyView<'_>) -> bool {
        bool::from(self.0.expose_serialized()[..].ct_eq(key.expose_serialized()))
    }
    fn identity(&self) -> usize {
        // The image owns the key while indexing its allocation. The address
        // orders internal groups and is never recorded, sent or dereferenced.
        Shared::as_ptr(&self.0).addr()
    }
}
impl fmt::Debug for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Zone([REDACTED])")
    }
}
// Payload allocations are immutable. Their last internal reference owns erasure;
// copying an image can therefore share bytes without making secret Clone/Hash
// APIs public or retaining an uncharged reference outside an image/query lease.
type SharedBytes = Shared<Zeroizing<Vec<u8>>>;
type SharedLabel = Shared<Vec<u8>>;

/// Erased owned record serialization. Debug reports size/count only. Immutable
/// payload sharing is private; no ordinary Clone/Hash implementation is exposed.
pub struct OwnedRecords(Shared<RecordBody>);
struct RecordBody {
    bytes: Zeroizing<Box<[u8]>>,
    count: u16,
}
impl RecordBody {
    fn allocate(count: u16, len: usize) -> Result<Self, Error> {
        let mut bytes = image::slots(len)?;
        bytes.resize(len, 0);
        // Choose the final allocation size before writing private records.
        Ok(Self {
            bytes: Zeroizing::new(bytes.into_boxed_slice()),
            count,
        })
    }
}
impl OwnedRecords {
    /// Copy an explicitly supplied validated record view into erased bounded storage.
    pub fn copy(records: Records<'_>, maximum: usize) -> Result<Self, Error> {
        if records.bytes().len() > maximum {
            return Err(Error::Capacity);
        }
        let mut body = RecordBody::allocate(records.count(), records.bytes().len())?;
        body.bytes.copy_from_slice(records.bytes());
        Ok(Self(Shared::new(body)))
    }
    /// Fill the final erased storage with original record bytes and validate the
    /// explicit count and framing. Check any smaller resource limit first.
    ///
    /// # Errors
    /// Propagates allocation, source and record framing errors. Failed loads
    /// erase any bytes already written.
    pub fn read_serialized<E: From<Error>>(
        count: u16,
        len: u16,
        read: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut body = RecordBody::allocate(count, usize::from(len))?;
        read(&mut body.bytes)?;
        Records::new(&body.bytes, count)?;
        Ok(Self(Shared::new(body)))
    }
    /// Build the canonical shared GNS serialization of borrowed actual records.
    pub fn serialize(records: &[RecordData<'_>], maximum: usize) -> Result<Self, Error> {
        if records.len() > usize::from(u16::MAX) {
            return Err(Error::Capacity);
        }
        let encoding = RecordEncoding::new(records)?;
        let n = encoding.encoded_len();
        if n > maximum {
            return Err(Error::Capacity);
        }
        Self::encode_prepared(encoding)
    }
    fn encode_prepared(encoding: RecordEncoding<'_>) -> Result<Self, Error> {
        let count = u16::try_from(encoding.count()).map_err(|_| Error::Capacity)?;
        let mut body = RecordBody::allocate(count, encoding.encoded_len())?;
        encoding.encode(&mut body.bytes)?;
        Ok(Self(Shared::new(body)))
    }
    /// Checked explicit sensitive borrowed wire view.
    pub fn view(&self) -> Result<Records<'_>, Error> {
        Records::new(self.serialized(), self.count())
    }
    /// Borrow the exact retained serialization to persist it without reparsing.
    #[must_use]
    pub fn serialized(&self) -> &[u8] {
        &self.0.bytes
    }
    /// Count retained without exposing payloads.
    #[must_use]
    pub fn count(&self) -> u16 {
        self.0.count
    }
    fn shared(&self) -> Self {
        Self(self.0.clone())
    }
    fn storage_cost(&self) -> Result<usize, Error> {
        rc_cost::<RecordBody>()?
            .checked_add(self.0.bytes.len())
            .ok_or(Error::Overflow)
    }
}
impl fmt::Debug for OwnedRecords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedRecords")
            .field("count", &self.count())
            .field("bytes", &self.serialized().len())
            .finish_non_exhaustive()
    }
}
/// One durable authority row. Labels/hints are never used as filesystem paths.
pub struct Row {
    pub(crate) zone: Zone,
    pub(crate) label: SharedLabel,
    pub(crate) records: OwnedRecords,
    pub(crate) hint: Option<SharedBytes>,
    pub(crate) serial: u64,
    pub(crate) withdrawal: Option<NonZeroU64>,
}
impl Row {
    /// Construct recovery input. Core::new additionally validates canonical NFC,
    /// uniqueness, serials, record limits and deduplicates equal opaque zones.
    pub fn new(
        zone: Zone,
        label: Vec<u8>,
        records: OwnedRecords,
        hint: Option<Zeroizing<Vec<u8>>>,
        serial: u64,
    ) -> Result<Self, Error> {
        Self::restore(zone, label, records, hint, serial, None)
    }
    /// Recover a durable row and any local private withdrawal horizon.
    pub fn restore(
        zone: Zone,
        label: Vec<u8>,
        records: OwnedRecords,
        hint: Option<Zeroizing<Vec<u8>>>,
        serial: u64,
        withdrawal: Option<NonZeroU64>,
    ) -> Result<Self, Error> {
        if serial == 0
            || label.contains(&0)
            || hint.as_ref().is_some_and(|h| h.contains(&0))
            || records.count() == 0 && (withdrawal.is_none() || hint.is_some())
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            zone,
            label: Shared::new(label),
            records,
            hint: hint.map(Shared::new),
            serial,
            withdrawal,
        })
    }
    /// Explicit opaque original authority.
    #[must_use]
    pub const fn zone(&self) -> &Zone {
        &self.zone
    }
    /// Stored canonical case-preserving NFC label.
    #[must_use]
    pub fn label(&self) -> &[u8] {
        &self.label
    }
    /// Stored sensitive record bytes.
    #[must_use]
    pub const fn records(&self) -> &OwnedRecords {
        &self.records
    }
    /// Actual advisory hint without NUL; absent differs from nonempty hint.
    #[must_use]
    pub fn hint(&self) -> Option<&[u8]> {
        self.hint.as_ref().map(|h| h.as_slice())
    }
    /// Actual monotonically allocated database-row serial.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.serial
    }
    /// Local retention deadline for records a prior version could still cache.
    #[must_use]
    pub const fn withdrawal(&self) -> Option<NonZeroU64> {
        self.withdrawal
    }
    fn shared(&self) -> Self {
        Self {
            zone: self.zone.clone(),
            label: self.label.clone(),
            records: self.records.shared(),
            hint: self.hint.clone(),
            serial: self.serial,
            withdrawal: self.withdrawal,
        }
    }
    fn payload_cost(&self) -> Result<usize, Error> {
        // Deliberately charge the full logical image, even when another image
        // shares an allocation. This keeps each independently retained image
        // sufficient after every other reference/lease has been released.
        retained_cost([
            rc_cost::<SecretKey>()?,
            label_cost(&self.label)?,
            self.records.storage_cost()?,
            hint_cost(self.hint.as_ref())?,
        ])
    }
}
impl fmt::Debug for Row {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Row")
            .field("serial", &self.serial)
            .field("label_bytes", &self.label.len())
            .field("records", &self.records)
            .field("hint_bytes", &self.hint.as_ref().map(|h| h.len()))
            .finish_non_exhaustive()
    }
}
struct SnapshotData {
    image: ImageRows,
    revision: u64,
    next_withdrawal_retirement: Option<NonZeroU64>,
    _lease: Lease,
}
/// Immutable original authority image and its retention credit. Clone never
/// copies a secret or payload. On atomic targets a disk worker can own a copy
/// of the reference while transaction and stream authority stay with the core.
#[derive(Clone)]
pub struct Snapshot(Shared<SnapshotData>);
impl Snapshot {
    /// Explicit stored rows, only from this immutable retained image.
    #[must_use]
    pub fn rows(&self) -> &[Row] {
        self.0.image.rows()
    }
    /// Process revision, independent of the actual persistence generation.
    #[must_use]
    pub fn revision(&self) -> u64 {
        self.0.revision
    }
    pub(crate) fn domain(&self) -> &Shared<Budget> {
        &self.0._lease.budget
    }
    pub(crate) fn same_source(&self, other: &Self) -> bool {
        Shared::ptr_eq(self.domain(), other.domain())
    }
    fn row(&self, index: RowIndex) -> Result<&Row, Error> {
        self.rows().get(index.get()).ok_or(Error::Conflict)
    }
}
impl fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("revision", &self.revision())
            .field("rows", &self.rows().len())
            .finish_non_exhaustive()
    }
}
pub(crate) fn retained_cost<const N: usize>(parts: [usize; N]) -> Result<usize, Error> {
    parts.into_iter().try_fold(0usize, |total, bytes| {
        total.checked_add(bytes).ok_or(Error::Overflow)
    })
}
// Rc and Arc both have a strong and weak pointer-width counter before their
// allocation value. Include the value header and alignment/tail padding; each
// owner below separately adds Vec's actual retained element capacity.
pub(crate) fn rc_cost<T>() -> Result<usize, Error> {
    let (layout, _) = Layout::new::<[usize; 2]>()
        .extend(Layout::new::<T>())
        .map_err(|_| Error::Overflow)?;
    Ok(layout.pad_to_align().size())
}
fn label_cost(label: &SharedLabel) -> Result<usize, Error> {
    rc_cost::<Vec<u8>>()?
        .checked_add(label.capacity())
        .ok_or(Error::Overflow)
}
fn hint_cost(hint: Option<&SharedBytes>) -> Result<usize, Error> {
    hint.map_or(Ok(0), |h| {
        rc_cost::<Zeroizing<Vec<u8>>>()?
            .checked_add(h.capacity())
            .ok_or(Error::Overflow)
    })
}
fn image_metadata(image: &ImageRows) -> Result<(usize, Option<NonZeroU64>), Error> {
    let mut cost = retained_cost([rc_cost::<SnapshotData>()?, image.storage_cost()?])?;
    let mut retirement = None;
    for row in image.rows() {
        cost = cost
            .checked_add(row.payload_cost()?)
            .ok_or(Error::Overflow)?;
        if let Some(at) = row.withdrawal_retirement()? {
            retirement = Some(retirement.map_or(at, |current: NonZeroU64| current.min(at)));
        }
    }
    Ok((cost, retirement))
}
fn snapshot(
    image: ImageRows,
    revision: u64,
    mut lease: Lease,
    maximum: usize,
) -> Result<Snapshot, Error> {
    let (cost, next_withdrawal_retirement) = image_metadata(&image)?;
    if cost > maximum {
        return Err(Error::Capacity);
    }
    lease.shrink(cost)?;
    Ok(Snapshot(Shared::new(SnapshotData {
        image,
        revision,
        next_withdrawal_retirement,
        _lease: lease,
    })))
}
fn copy(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(bytes.len())
        .map_err(|_| Error::Capacity)?;
    v.extend_from_slice(bytes);
    Ok(v)
}
fn scratch<T: Clone>(n: usize, value: T) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    grow(&mut v, n, value)?;
    Ok(v)
}
fn grow<T: Clone>(values: &mut Vec<T>, n: usize, value: T) -> Result<(), Error> {
    if n > values.len() {
        values
            .try_reserve_exact(n - values.len())
            .map_err(|_| Error::Capacity)?;
        values.resize(n, value);
    }
    Ok(())
}
fn blank() -> RecordData<'static> {
    RecordData {
        expiration_time: 0,
        record_type: RecordType::new(0),
        flags: RecordFlags::from_bits_preserve(0),
        data: &[],
    }
}
fn decode_records<'a>(
    set: RecordSet<'a>,
    maximum: usize,
    table: &mut Vec<RecordData<'a>>,
) -> Result<(), Error> {
    if set.len() > maximum {
        return Err(Error::Capacity);
    }
    table.clear();
    table
        .try_reserve_exact(set.len())
        .map_err(|_| Error::Capacity)?;
    for r in set.iter() {
        table.push(r?);
    }
    Ok(())
}
/// Owned actual query data. It has no key/record Clone/Hash/Serialize or secret
/// Debug. Its lease counts retained bytes until the caller drops the reply.
pub struct Query {
    zone: Zone,
    label: SharedLabel,
    records: OwnedRecords,
    hint: Option<SharedBytes>,
    found: bool,
    expires: u64,
    _lease: Lease,
}
impl Query {
    /// Explicit opaque authority on this original query.
    #[must_use]
    pub const fn zone(&self) -> &Zone {
        &self.zone
    }
    /// Actual canonical returned label.
    #[must_use]
    pub fn label(&self) -> &[u8] {
        &self.label
    }
    /// Checked sensitive serialized records.
    pub fn records(&self) -> Result<Records<'_>, Error> {
        self.records.view()
    }
    /// Actual row existence, even when all record payloads were filtered out.
    #[must_use]
    pub const fn found(&self) -> bool {
        self.found
    }
    /// Actual filtered record-set expiry including its live tombstone floor.
    #[must_use]
    pub const fn expires(&self) -> u64 {
        self.expires
    }
    /// Actual previous advisory hint, excluding NUL.
    #[must_use]
    pub fn hint(&self) -> Option<&[u8]> {
        self.hint.as_ref().map(|h| h.as_slice())
    }
}
impl fmt::Debug for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Query")
            .field("found", &self.found)
            .field("records", &self.records)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}
/// A business reply, available from an actual provider commit or a defined
/// read/no-op. No local frame write is interpreted as this result.
#[derive(Debug)]
pub enum Reply {
    /// Numeric Store/conditional-hint result.
    Generic {
        /// Actual code.
        code: Code,
    },
    /// Advisory begin's previous record/hint view.
    Edit {
        /// Actual code, encoded16-bit by the wire owner.
        code: Code,
        /// Actual original data before the hint replacement.
        query: Query,
    },
}
impl Reply {
    /// Numeric diagnostic only; no secret material.
    #[must_use]
    pub const fn code(&self) -> Code {
        match self {
            Self::Generic { code } | Self::Edit { code, .. } => *code,
        }
    }
}
struct Domain {
    _private: u8,
}
/// Original staged provider transaction, not a wire RID or reusable generation.
#[derive(Clone)]
pub struct Transaction {
    domain: Rc<Domain>,
    serial: u64,
}
impl PartialEq for Transaction {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain) && self.serial == other.serial
    }
}
impl Eq for Transaction {}
impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("NamestoreTransaction")
            .field(&self.serial)
            .finish()
    }
}
/// Actual authority mutation family. Hint changes do not generate record events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    /// Batch replacement/deletion.
    Store,
    /// Advisory hint begin.
    EditBegin,
    /// Conditional advisory hint replacement.
    EditCancel,
    /// Physical removal of expired withdrawal-only rows.
    RetireWithdrawals,
}

enum Mutation {
    Store(Code),
    EditBegin(Query),
    EditCancel,
    RetireWithdrawals,
}

impl Mutation {
    fn into_outcome(self) -> (ChangeKind, Option<Reply>) {
        match self {
            Self::Store(code) => (ChangeKind::Store, Some(Reply::Generic { code })),
            Self::EditBegin(query) => (
                ChangeKind::EditBegin,
                Some(Reply::Edit {
                    code: Code::NONE,
                    query,
                }),
            ),
            Self::EditCancel => (
                ChangeKind::EditCancel,
                Some(Reply::Generic { code: Code::NONE }),
            ),
            Self::RetireWithdrawals => (ChangeKind::RetireWithdrawals, None),
        }
    }
}

struct Delta {
    before: Option<RowIndex>,
    after: Option<RowIndex>,
}
impl Delta {
    fn hint(row: RowIndex) -> Result<Vec<Self>, Error> {
        let mut mutations = Vec::new();
        mutations
            .try_reserve_exact(1)
            .map_err(|_| Error::Capacity)?;
        mutations.push(Self {
            before: Some(row),
            after: Some(row),
        });
        Ok(mutations)
    }
}
struct ChangeData {
    before: Snapshot,
    after: Snapshot,
    kind: ChangeKind,
    deltas: Vec<Delta>,
    _lease: Lease,
}
/// Committed record change shared with bounded monitor owners. Clone retains
/// immutable state; it never duplicates secrets or record payloads.
#[derive(Clone)]
pub struct Change(Shared<ChangeData>);
impl Change {
    /// Original image before this actual commit.
    #[must_use]
    pub fn before(&self) -> &Snapshot {
        &self.0.before
    }
    /// Original image after this actual commit.
    #[must_use]
    pub fn after(&self) -> &Snapshot {
        &self.0.after
    }
    /// Actual mutation family.
    #[must_use]
    pub fn kind(&self) -> ChangeKind {
        self.0.kind
    }
    /// Actual complete changed-label count; a batch coalesces repeated labels.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.kind() {
            ChangeKind::Store => self.0.deltas.len(),
            ChangeKind::EditBegin | ChangeKind::EditCancel | ChangeKind::RetireWithdrawals => 0,
        }
    }
    /// No record payload changed (e.g. hint-only mutation).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Borrow original before/after rows by changed-label position.
    pub fn changed(&self, index: usize) -> Result<Changed<'_>, Error> {
        if index >= self.len() {
            return Err(Error::InvalidInput);
        }
        self.mutated(index)
    }
    fn mutated(&self, index: usize) -> Result<Changed<'_>, Error> {
        let d = self.0.deltas.get(index).ok_or(Error::InvalidInput)?;
        let before = d.before.map(|row| self.0.before.row(row)).transpose()?;
        let after = d.after.map(|row| self.0.after.row(row)).transpose()?;
        let original = after.or(before).ok_or(Error::Conflict)?;
        Ok(Changed {
            zone: original.zone(),
            label: original.label(),
            before,
            after,
        })
    }
}
impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Change")
            .field("revision", &self.after().revision())
            .field("kind", &self.kind())
            .field("labels", &self.len())
            .finish_non_exhaustive()
    }
}
/// Borrow one actual changed label; deletion retains its original zone/label.
pub struct Changed<'a> {
    /// Original opaque authority.
    pub zone: &'a Zone,
    /// Original canonical label.
    pub label: &'a [u8],
    /// Row before the actual commit.
    pub before: Option<&'a Row>,
    /// Row after the actual commit; None is physical deletion.
    pub after: Option<&'a Row>,
}
struct Staged {
    transaction: Transaction,
    change: Change,
    reply: Option<Reply>,
    next_record: u64,
    queued: bool,
}
/// Original provider plan. The caller must actually admit the after-image,
/// then call queued, and supply its real commit/known-abort/unknown outcome.
pub struct StageView<'a> {
    /// Original non-forgeable transaction.
    pub transaction: &'a Transaction,
    /// Original current image.
    pub before: &'a Snapshot,
    /// Fully prepared immutable after-image.
    pub after: &'a Snapshot,
    /// Mutation kind.
    pub kind: ChangeKind,
    /// Actual original worker admission recorded.
    pub queued: bool,
    change: &'a Change,
}
impl StageView<'_> {
    /// Original bounded physical writes, including editor hints which remain
    /// invisible to record monitors. Retains both images and their credits.
    #[must_use]
    pub fn persistence(&self) -> Persistence {
        Persistence(self.change.clone())
    }
}
/// Immutable physical row mutations of one prepared authority transaction.
pub struct Persistence(Change);
impl Persistence {
    /// Kind of original mutation naming the columns to write.
    #[must_use]
    pub fn kind(&self) -> ChangeKind {
        self.0.kind()
    }

    /// Borrow each touched row without copying record bytes, keys or hints.
    pub fn rows_to_persist(&self) -> impl ExactSizeIterator<Item = Result<Changed<'_>, Error>> {
        (0..self.0.0.deltas.len()).map(|index| self.0.mutated(index))
    }
}
/// No provider effect, or one complete immutable provider plan.
#[derive(Debug)]
pub enum Decision {
    /// Actual validation/no-op/read result.
    Immediate(Reply),
    /// Fully prepared transaction, not yet provider-admitted.
    Prepared(Transaction),
}
/// Only an actual original queued provider outcome authorizes commit(). This
/// value contains its prepared reply and immutable changes, with no new copies.
#[derive(Debug)]
pub struct Committed {
    /// Actual business reply, if the transaction came from a client command.
    pub reply: Option<Reply>,
    /// Immutable committed changes for original monitors.
    pub change: Change,
}
/// Bounded authoritative inventory. It contains no CLIENT/clock/task/IO or
/// default/identity/namecache policy. Explicit Unknown permanently stops reads
/// and mutations until an external actual recovery constructs a new Core.
pub struct Core {
    pub(crate) limits: Limits,
    pub(crate) current: Snapshot,
    budget: Shared<Budget>,
    critical: fn(RecordType) -> bool,
    domain: Rc<Domain>,
    next_tx: u64,
    next_record: u64,
    pending: Option<Staged>,
    unknown: bool,
}
impl Core {
    /// Recover actual caller-owned persisted rows. The registry predicate must
    /// describe the caller's actual record semantics; no plugin/RNG is loaded.
    pub fn new(
        limits: Limits,
        mut rows: Vec<Row>,
        critical: fn(RecordType) -> bool,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if rows.len() > limits.rows {
            return Err(Error::Capacity);
        }
        rows.sort_unstable_by_key(|r| r.serial);
        let mut authorities: Vec<Zone> = Vec::new();
        let mut last = None;
        let mut labels = LabelScratch::new();
        for row in &mut rows {
            if row.label.len() > limits.label_bytes
                || labels.normalize(&row.label, limits)? != row.label.as_slice()
                || usize::from(row.records.count()) > limits.records_per_set
                || row.records.serialized().len() > limits.record_bytes
                || row
                    .hint
                    .as_ref()
                    .is_some_and(|h| h.len() > limits.hint_bytes)
            {
                return Err(Error::InvalidInput);
            }
            // Store preparation has already removed expired values. Recovery
            // validates the complete retained local set at time zero, without
            // inventing a new recovery clock or discarding data under a rollback.
            validate_authoritative_iter(&row.label, row.records.view()?.records().iter(), |_| {
                true
            })?;
            if last == Some(row.serial) {
                return Err(Error::Conflict);
            }
            last = Some(row.serial);
            if let Some(shared) = authorities.iter().find(|zone| zone.same(&row.zone)) {
                row.zone = shared.clone();
            } else {
                if authorities.len() == limits.zones {
                    return Err(Error::Capacity);
                }
                authorities.try_reserve(1).map_err(|_| Error::Capacity)?;
                authorities.push(row.zone.clone());
            }
        }
        let zones = authorities.len();
        drop(authorities);
        let next_record = last.unwrap_or(0).checked_add(1).ok_or(Error::Overflow)?;
        let budget = Shared::new(Budget::new(limits.retained_bytes));
        let lease = budget.reserve(limits.image_bytes)?;
        let image = ImageRows::recover(rows, zones)?;
        let current = snapshot(image, 0, lease, limits.image_bytes)?;
        Ok(Self {
            limits,
            current,
            budget,
            critical,
            domain: Rc::new(Domain { _private: 0 }),
            next_tx: 1,
            next_record,
            pending: None,
            unknown: false,
        })
    }
    pub(crate) fn stream_lease(&self, bytes: usize) -> Result<Lease, Error> {
        self.live()?;
        self.budget.reserve(bytes)
    }
    pub(crate) fn source(&self, snapshot: &Snapshot) -> Result<(), Error> {
        self.live()?;
        if !snapshot.same_source(&self.current) {
            return Err(Error::StaleGeneration);
        }
        Ok(())
    }
    pub(crate) fn source_domain(&self, domain: &Shared<Budget>) -> Result<(), Error> {
        self.live()?;
        if !Shared::ptr_eq(domain, &self.budget) {
            return Err(Error::StaleGeneration);
        }
        Ok(())
    }
    fn live(&self) -> Result<(), Error> {
        if self.unknown {
            Err(Error::OutcomeUnknown)
        } else {
            Ok(())
        }
    }
    /// Retain the actual committed image. New reads stop after Unknown.
    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        self.live()?;
        Ok(self.current.clone())
    }
    /// Current original immutable provider plan, with no prepared success reply.
    #[must_use]
    pub fn staged(&self) -> Option<StageView<'_>> {
        self.pending.as_ref().map(|s| StageView {
            transaction: &s.transaction,
            before: s.change.before(),
            after: s.change.after(),
            kind: s.change.kind(),
            queued: s.queued,
            change: &s.change,
        })
    }
    fn zone(&self, key: SecretKeyView<'_>) -> Result<Zone, Error> {
        match self.current.resolve_zone(key) {
            Some(zone) => Ok(zone.clone()),
            None => Zone::from_view(key),
        }
    }
    fn plan(
        &mut self,
        image: ImageRows,
        deltas: Vec<Delta>,
        mutation: Mutation,
        next_record: u64,
        leases: (Lease, Lease),
    ) -> Result<Transaction, Error> {
        let (lease, meta) = leases;
        let revision = self
            .current
            .revision()
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let next_tx = self.next_tx.checked_add(1).ok_or(Error::Overflow)?;
        let after = snapshot(image, revision, lease, self.limits.image_bytes)?;
        let (kind, reply) = mutation.into_outcome();
        let change = Change(Shared::new(ChangeData {
            before: self.current.clone(),
            after,
            kind,
            deltas,
            _lease: meta,
        }));
        let transaction = Transaction {
            domain: self.domain.clone(),
            serial: self.next_tx,
        };
        self.pending = Some(Staged {
            transaction: transaction.clone(),
            change,
            reply,
            next_record,
            queued: false,
        });
        self.next_tx = next_tx;
        Ok(transaction)
    }
    fn reservation(&self, changed: usize) -> Result<(Lease, Lease), Error> {
        let image = self.budget.reserve(self.limits.image_bytes)?;
        let metadata = changed
            .checked_mul(mem::size_of::<Delta>())
            .and_then(|n| n.checked_add(mem::size_of::<ChangeData>() + 2 * mem::size_of::<usize>()))
            .ok_or(Error::Overflow)?;
        let meta = self.budget.reserve(metadata)?;
        Ok((image, meta))
    }
    fn begin(&self) -> Result<(), Error> {
        self.live()?;
        if self.pending.is_some() {
            Err(Error::WouldBlock)
        } else {
            Ok(())
        }
    }
    /// Normalize/read one actual label with the explicit source time/filter.
    /// Maintenance lookup retains apex nicknames for read-modify-write. A found
    /// row may legitimately return zero visible payloads.
    pub fn lookup(
        &self,
        key: SecretKeyView<'_>,
        name: &[u8],
        filter: Filter,
        now: u64,
    ) -> Result<Query, Error> {
        self.live()?;
        let mut labels = LabelScratch::new();
        let name = labels.normalize(name, self.limits)?;
        let zone = self.zone(key)?;
        let row = self
            .current
            .0
            .image
            .label(&zone, name)
            .map(|index| self.current.row(index))
            .transpose()?;
        self.query(
            &self.current,
            zone,
            name,
            row,
            ReadPolicy {
                now,
                view: RecordView::Lookup(filter),
            },
        )
    }
    /// Find the first actual typed delegation record in this private authority.
    /// No signing, public-key derivation or secret-derived hash is performed.
    pub fn zone_to_name(
        &self,
        key: SecretKeyView<'_>,
        target: ZoneKey,
    ) -> Result<Option<Query>, Error> {
        self.live()?;
        let image = &self.current.0.image;
        let Some(zone) = image.resolve(key) else {
            return Ok(None);
        };
        for row in image.zone_rows(zone) {
            for record in row.records.view()?.records().iter() {
                if ZoneKey::from_record(&record?).is_ok_and(|p| p == target) {
                    return self.raw_query(row).map(Some);
                }
            }
        }
        Ok(None)
    }
    fn query_lease(
        &self,
        label: &SharedLabel,
        records: &OwnedRecords,
        hint: Option<&SharedBytes>,
    ) -> Result<Lease, Error> {
        let cost = retained_cost([
            mem::size_of::<Query>(),
            rc_cost::<SecretKey>()?,
            label_cost(label)?,
            records.storage_cost()?,
            hint_cost(hint)?,
        ])?;
        self.budget.reserve(cost)
    }
    fn raw_query(&self, row: &Row) -> Result<Query, Error> {
        let lease = self.query_lease(&row.label, &row.records, row.hint.as_ref())?;
        Ok(Query {
            zone: row.zone.clone(),
            label: row.label.clone(),
            records: row.records.shared(),
            hint: row.hint.clone(),
            found: true,
            expires: 0,
            _lease: lease,
        })
    }
    pub(crate) fn query(
        &self,
        snapshot: &Snapshot,
        zone: Zone,
        name: &[u8],
        row: Option<&Row>,
        policy: ReadPolicy,
    ) -> Result<Query, Error> {
        self.source(snapshot)?;
        let (found, records, hint, expires) = if let Some(row) = row {
            let (records, expires) = row.records.project(
                name,
                policy,
                row.withdrawal,
                snapshot.nickname(&zone, name)?,
                self.critical,
                self.limits.record_bytes,
            )?;
            (
                row.records.count() != 0 || records.count() != 0,
                records,
                row.hint.clone(),
                expires,
            )
        } else {
            (
                false,
                OwnedRecords::copy(Records::empty()?, self.limits.record_bytes)?,
                None,
                0,
            )
        };
        let label = match row {
            Some(row) => row.label.clone(),
            None => Shared::new(copy(name)?),
        };
        let lease = self.query_lease(&label, &records, hint.as_ref())?;
        Ok(Query {
            zone,
            label,
            records,
            hint,
            found,
            expires,
            _lease: lease,
        })
    }
    /// Prepare actual advisory begin on an existing label. Missing rows return
    /// NO_RESULTS without fabricating a stored lock. The edit response retains
    /// the original apex nickname. Prior record data is frozen before any
    /// replacement of the hint and, for a change, returned after actual commit.
    pub fn edit_begin(
        &mut self,
        key: SecretKeyView<'_>,
        name: &[u8],
        hint: &[u8],
        now: u64,
    ) -> Result<Decision, Error> {
        self.begin()?;
        self.check_hint(hint)?;
        let mut labels = LabelScratch::new();
        let name = labels.normalize(name, self.limits)?;
        let zone = self.zone(key)?;
        let index = self.current.0.image.label(&zone, name);
        let mut query = self.query(
            &self.current,
            zone,
            name,
            index.map(|row| self.current.row(row)).transpose()?,
            ReadPolicy {
                now,
                view: RecordView::Edit,
            },
        )?;
        let Some(i) = index.filter(|_| query.found()) else {
            return Ok(Decision::Immediate(Reply::Edit {
                code: Code::NO_RESULTS,
                query,
            }));
        };
        if query.hint() == Some(hint) || hint.is_empty() && query.hint.is_none() {
            query.hint = None;
            return Ok(Decision::Immediate(Reply::Edit {
                code: Code::NONE,
                query,
            }));
        }
        let (image, meta) = self.reservation(1)?;
        let hint = if hint.is_empty() {
            None
        } else {
            Some(Shared::new(Zeroizing::new(copy(hint)?)))
        };
        let rows = self.current.0.image.with_hint(i, hint)?;
        self.plan(
            rows,
            Delta::hint(i)?,
            Mutation::EditBegin(query),
            self.next_record,
            (image, meta),
        )
        .map(Decision::Prepared)
    }
    /// Conditionally replace the matching hint. Missing/mismatching values are
    /// actual no-ops; this is never treated as cancellation of another RPC.
    pub fn edit_cancel(
        &mut self,
        key: SecretKeyView<'_>,
        name: &[u8],
        expected: &[u8],
        replacement: &[u8],
    ) -> Result<Decision, Error> {
        self.begin()?;
        self.check_hint(expected)?;
        self.check_hint(replacement)?;
        let mut labels = LabelScratch::new();
        let name = labels.normalize(name, self.limits)?;
        let zone = self.zone(key)?;
        let Some(i) = self.current.0.image.label(&zone, name) else {
            return Ok(Decision::Immediate(Reply::Generic { code: Code::NONE }));
        };
        let row = self.current.row(i)?;
        if row.records.count() == 0
            || row.hint().unwrap_or(&[]) != expected
            || expected == replacement
        {
            return Ok(Decision::Immediate(Reply::Generic { code: Code::NONE }));
        }
        let (image, meta) = self.reservation(1)?;
        let hint = if replacement.is_empty() {
            None
        } else {
            Some(Shared::new(Zeroizing::new(copy(replacement)?)))
        };
        let rows = self.current.0.image.with_hint(i, hint)?;
        self.plan(
            rows,
            Delta::hint(i)?,
            Mutation::EditCancel,
            self.next_record,
            (image, meta),
        )
        .map(Decision::Prepared)
    }
    fn check_hint(&self, h: &[u8]) -> Result<(), Error> {
        if h.len() > self.limits.hint_bytes {
            return Err(Error::TooLarge);
        }
        if h.contains(&0) {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    fn checked(&self, t: &Transaction) -> Result<&Staged, Error> {
        self.live()?;
        self.pending
            .as_ref()
            .filter(|s| s.transaction == *t)
            .ok_or(Error::Stale)
    }
    /// Record actual original provider admission, never success or durability.
    pub fn queued(&mut self, t: &Transaction) -> Result<(), Error> {
        if self.checked(t)?.queued {
            return Err(Error::Replay);
        }
        if let Some(s) = self.pending.as_mut() {
            s.queued = true;
        }
        Ok(())
    }
    /// Consume the original provider's actual durable commit. Only preallocated
    /// state is moved; original monitor changes and reply remain immutable.
    pub fn commit(&mut self, t: &Transaction) -> Result<Committed, Error> {
        if !self.checked(t)?.queued {
            return Err(Error::NotReady);
        }
        let s = self.pending.take().ok_or(Error::Stale)?;
        self.current = s.change.after().clone();
        self.next_record = s.next_record;
        Ok(Committed {
            reply: s.reply,
            change: s.change,
        })
    }
    /// Settle a proven original prepublication failure. A timeout is insufficient
    /// proof; never pass NONE or use this as guessed rollback after exposure.
    pub fn abort(&mut self, t: &Transaction, code: Code) -> Result<Code, Error> {
        self.checked(t)?;
        if code == Code::NONE {
            return Err(Error::InvalidInput);
        }
        drop(self.pending.take());
        Ok(code)
    }
    /// Latch an actual admitted indeterminate provider outcome. Native owners
    /// must independently stop MQs and explicitly recover persisted state.
    pub fn unknown(&mut self, t: &Transaction) -> Result<(), Error> {
        if !self.checked(t)?.queued {
            return Err(Error::NotReady);
        }
        self.unknown = true;
        self.budget.stop();
        drop(self.pending.take());
        Ok(())
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.budget.stop();
    }
}

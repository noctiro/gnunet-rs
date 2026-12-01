//! Allocated bounded inventory/scheduling. Only explicit verified HELLOs enter it.
use crate::{Advertisement, BODY_BYTES, Error, MIN_CONNECTIONS};
use alloc::{rc::Rc, vec::Vec};
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};
use inventory::Inventory;
use zeroize::Zeroizing;

mod inventory;
pub use inventory::HelloFrame;

const SECOND: u64 = 1_000_000;
const HOUR: u64 = 3_600 * SECOND;

/// Active official function selection; each role can be driven independently.
#[derive(Clone, Copy, Debug, Default)]
pub struct Modes {
    /// Bootstrap below the actual CORE connection threshold.
    pub bootstrap: bool,
    /// Test actual received CORE advertisements and remember obtainable URLs.
    pub learning: bool,
    /// Publish the current verified PEERSTORE HELLO inventory over HTTP.
    pub provide: bool,
    /// Advertise the actual configured/bound publication endpoint to new peers.
    pub advertise: bool,
}
/// Explicit metadata/body limits, separate from native HTTP/socket limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Configured and learned URI rows combined.
    pub urls: usize,
    /// Maximum accepted learned rows, official default 30.
    pub learned: usize,
    /// Maximum current HELLO identities.
    pub hellos: usize,
    /// Aggregate retained frame and derived URI allocation capacity.
    pub hello_bytes: usize,
    /// Original HTTP-to-PEERSTORE round lifetime in microseconds.
    pub operation_micros: u64,
    /// Maximum complete downloaded body bytes.
    pub body_bytes: usize,
    /// Finite retry-history cap; default covers the bounded 64-peer core client.
    pub max_backoff_micros: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            urls: 64,
            learned: 30,
            hellos: 4096,
            hello_bytes: 4 * BODY_BYTES,
            operation_micros: 60 * SECOND,
            body_bytes: BODY_BYTES,
            max_backoff_micros: 65 * HOUR,
        }
    }
}

/// Immutable URI bytes; clones share one zeroizing allocation. Diagnostics never
/// print URI credentials, query parameters, or path tokens.
#[derive(Clone)]
pub struct Uri(Rc<Zeroizing<Vec<u8>>>);
impl Uri {
    /// Bound and copy a URI after the native URL implementation validates its
    /// scheme/host. This primitive does not pretend to be an HTTP URL parser.
    pub fn copy_from(input: &[u8]) -> Result<Self, Error> {
        Advertisement::new(input)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(input.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(input);
        Ok(Self(Rc::new(Zeroizing::new(bytes))))
    }
    /// Original immutable URI, potentially sensitive.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}
impl core::fmt::Debug for Uri {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Uri")
            .field("bytes", &self.bytes().len())
            .field("value", &"[redacted]")
            .finish()
    }
}

/// Actual original public CORE advertiser metadata. This is correlation only;
/// the native owner retains the actual CORE epoch and peer-generation token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertiser {
    /// Host-local checked source serial, never wire-visible or reused.
    pub source: u64,
    /// Actual CORE peer identity bytes.
    pub peer: [u8; 32],
}
/// Original immutable download allocation. A new HTTP round never reuses it.
#[derive(Clone)]
pub struct Job {
    domain: Rc<()>,
    serial: u64,
}
impl PartialEq for Job {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain) && self.serial == other.serial
    }
}
impl Eq for Job {}
impl core::fmt::Debug for Job {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("HostlistJob")
            .field(&Rc::as_ptr(&self.domain))
            .field(&self.serial)
            .finish()
    }
}
/// Original fresh HTTP intent. Completion must use this exact job.
#[derive(Clone, Debug)]
pub struct Fetch {
    /// Original checked allocation.
    pub job: Job,
    /// Frozen actual URL bytes.
    pub uri: Uri,
    /// Original absolute logical deadline, shared by HTTP and HELLO-add phases.
    pub until: u64,
    /// Original advertisement metadata for a test, otherwise configured/known URL.
    pub advertiser: Option<Advertiser>,
    entry: u64,
}
/// Actual round observations. Separate local validity from real storage receipts.
#[derive(Clone, Copy, Debug, Default)]
pub struct DownloadOutcome {
    /// HTTP succeeded with complete bounded body and complete frame boundaries.
    pub complete: bool,
    /// Frames passing actual signature/expiry checking under the selected profile.
    pub verified: u32,
    /// Invalid framing, signature, identity, or expiry observations.
    pub invalid: u32,
    /// Actual original PEERSTORE STORE_RESULT with raw GNUNET_OK (1).
    pub stored: u32,
    /// Actual newer HELLO already present after original scan/stop completion.
    pub existing_newer: u32,
    /// Indeterminate/local failed storage operations; never counted as stored.
    pub indeterminate: u32,
}
/// Durable public learned-URL metadata. It does not restore a live HTTP/source,
/// a previous verification result, or authority to reuse an old callback.
#[derive(Clone, Debug)]
pub struct Learned {
    /// Bounded URI; native persistence excludes credential-bearing URLs.
    pub uri: Uri,
    /// Historical bounded quality score.
    pub quality: u64,
    /// Number of historical actual rounds.
    pub times_used: u32,
    /// Original historical logical timestamp, not a current source lease.
    pub created: u64,
    /// Last actual round timestamp.
    pub last_used: u64,
    /// Verified HELLOs observed in last completed round, not stored count.
    pub hello_count: u32,
}
struct Entry {
    serial: u64,
    data: Learned,
    persist: bool,
}

enum CandidateSlot {
    ReservedAppend,
    ReplaceLearned,
}

struct Candidate {
    entry: Entry,
    advertiser: Advertiser,
    slot: CandidateSlot,
}

/// Bounded scheduling and verified inventory; native effects remain caller-owned.
pub struct Core {
    limits: Limits,
    modes: Modes,
    domain: Rc<()>,
    serial: u64,
    // The configured prefix stays fixed; learned rows append or replace in the suffix.
    entries: Vec<Entry>,
    configured: usize,
    inventory: Inventory,
    active: Option<Fetch>,
    candidate: Option<Candidate>,
    next_check: u64,
    delay: u64,
    learn_after: u64,
    configured_cursor: usize,
    learned_cursor: usize,
    alternate: bool,
    dirty: u64,
}
impl Core {
    /// Start with the explicit configured URLs and an empty HELLO inventory.
    /// Additional rows are allocated within the limits when they are admitted.
    pub fn new(limits: Limits, modes: Modes, configured: &[Uri], now: u64) -> Result<Self, Error> {
        if limits.urls == 0
            || limits.learned == 0
            || limits.learned > limits.urls
            || configured.len() > limits.urls
            || limits.hellos == 0
            || limits.hello_bytes == 0
            || limits.body_bytes == 0
            || limits.operation_micros == 0
            || limits.max_backoff_micros == 0
            || limits.max_backoff_micros == u64::MAX
            || limits.operation_micros == u64::MAX
            || now == u64::MAX
        {
            return Err(Error::InvalidInput);
        }
        validate_array_capacity::<Entry>(limits.urls)?;
        let inventory = Inventory::new(limits.hellos)?;
        let mut entries = Vec::new();
        let mut serial = 0u64;
        for uri in configured {
            if entries
                .iter()
                .any(|e: &Entry| e.data.uri.bytes() == uri.bytes())
            {
                continue;
            }
            serial = serial.checked_add(1).ok_or(Error::Overflow)?;
            try_reserve_bounded(&mut entries, limits.urls, 1)?;
            entries.push(Entry {
                serial,
                data: Learned {
                    uri: uri.clone(),
                    quality: 10_000,
                    times_used: 0,
                    created: now,
                    last_used: 0,
                    hello_count: 0,
                },
                persist: false,
            });
        }
        Ok(Self {
            limits,
            modes,
            domain: Rc::new(()),
            serial,
            configured: entries.len(),
            entries,
            inventory,
            active: None,
            candidate: None,
            next_check: now,
            delay: 0,
            learn_after: now,
            configured_cursor: 0,
            learned_cursor: 0,
            alternate: false,
            dirty: 0,
        })
    }
    /// Pure active function selection.
    pub const fn modes(&self) -> Modes {
        self.modes
    }
    /// Current inventory revision; a snapshot must also respect original expiries.
    pub const fn revision(&self) -> u64 {
        self.inventory.revision()
    }
    /// Learned-history revision; only an actual worker receipt can call it durable.
    pub const fn learned_revision(&self) -> u64 {
        self.dirty
    }
    /// Borrow only currently valid verified entries. Clock rollback never revives
    /// a physically pruned entry or retags a future check as a past verification.
    pub fn hellos(&self, now: u64) -> impl Iterator<Item = &HelloFrame> {
        self.inventory.live(now)
    }
    /// Minimum current cache expiry, including rows not yet physically pruned.
    pub fn next_expiry(&self) -> Option<u64> {
        self.inventory.next_expiry()
    }
    /// Current count, for bounded response preflight.
    pub fn hello_count(&self) -> usize {
        self.inventory.len()
    }
    /// Historical retry interval; this is not a live timer or provider result.
    pub const fn retry_delay(&self) -> u64 {
        self.delay
    }
    /// Restore only historical bounded scheduling metadata before any admission.
    pub fn restore_retry_delay(&mut self, delay: u64) -> Result<(), Error> {
        if self.active.is_some()
            || self.candidate.is_some()
            || delay > self.limits.max_backoff_micros
        {
            return Err(Error::InvalidInput);
        }
        self.delay = delay;
        Ok(())
    }
    /// Remove a peer after an actual empty/deleted monitor record.
    pub fn remove(&mut self, peer: [u8; 32]) -> Result<bool, Error> {
        self.inventory.remove(peer)
    }
    /// Admit one actual newly verified monitor record, atomically against limits.
    pub fn accept(&mut self, frame: HelloFrame, now: u64) -> Result<bool, Error> {
        self.inventory.accept(frame, now, &self.limits)
    }
    /// Physically forget expired records. It is safe to call without HTTP progress.
    pub fn expire(&mut self, now: u64) -> Result<bool, Error> {
        self.inventory.expire(now)
    }
    /// Restore historical public metadata after actual qualified load. No old
    /// provider or signature-check authority is restored. Configured duplicates win.
    pub fn restore(&mut self, data: Learned) -> Result<bool, Error> {
        if self.active.is_some() || self.candidate.is_some() {
            return Err(Error::Conflict);
        }
        if self
            .entries
            .iter()
            .any(|e| e.data.uri.bytes() == data.uri.bytes())
        {
            return Ok(false);
        }
        if self.learned_full() {
            return Err(Error::Capacity);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        try_reserve_bounded(&mut self.entries, self.limits.urls, 1)?;
        self.entries.push(Entry {
            serial,
            data,
            persist: true,
        });
        self.serial = serial;
        Ok(true)
    }
    /// Accept one original CORE advertisement for an actual HTTP test. `persist`
    /// must be false for a URI containing user credentials; the native URL parser
    /// checks that condition. Tests are rate-limited to one new candidate per 3s.
    pub fn advertise(
        &mut self,
        uri: Uri,
        origin: Advertiser,
        persist: bool,
        now: u64,
    ) -> Result<bool, Error> {
        if !self.modes.learning || now < self.learn_after || self.candidate.is_some() {
            return Ok(false);
        }
        if self
            .entries
            .iter()
            .any(|e| e.data.uri.bytes() == uri.bytes())
        {
            return Ok(false);
        }
        let slot = if self.learned_full() {
            if self.entries.len() == self.configured {
                return Err(Error::Capacity);
            }
            CandidateSlot::ReplaceLearned
        } else {
            CandidateSlot::ReservedAppend
        };
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        if matches!(slot, CandidateSlot::ReservedAppend) {
            // Restore is excluded until this candidate is settled.
            try_reserve_bounded(&mut self.entries, self.limits.urls, 1)?;
        }
        self.candidate = Some(Candidate {
            entry: Entry {
                serial,
                data: Learned {
                    uri,
                    quality: 10_000,
                    times_used: 0,
                    created: now,
                    last_used: 0,
                    hello_count: 0,
                },
                persist,
            },
            advertiser: origin,
            slot,
        });
        self.serial = serial;
        self.learn_after = now.saturating_add(3 * SECOND).min(u64::MAX - 1);
        Ok(true)
    }

    fn learned_full(&self) -> bool {
        self.entries.len() >= self.limits.urls
            || self.entries.len() - self.configured >= self.limits.learned
    }

    /// Prepare one fresh bounded download intent. Native admission is explicit;
    /// call `abandon` if resource reservation fails before any network effect.
    pub fn next(
        &mut self,
        now: u64,
        connections: usize,
        daemon_until: u64,
    ) -> Result<Option<Fetch>, Error> {
        if self.active.is_some() || now >= daemon_until {
            return Ok(None);
        }
        if self.candidate.is_none()
            && (!self.modes.bootstrap || connections >= MIN_CONNECTIONS || now < self.next_check)
        {
            return Ok(None);
        }
        let (entry, advertiser) = if let Some(candidate) = &self.candidate {
            (Some(&candidate.entry), Some(candidate.advertiser))
        } else {
            let (configured, learned) = self.entries.split_at(self.configured);
            let use_learned = self.modes.learning && !learned.is_empty() && self.alternate;
            self.alternate = !self.alternate;
            let (rows, cursor) = if use_learned {
                (learned, &mut self.learned_cursor)
            } else {
                (configured, &mut self.configured_cursor)
            };
            let entry = if rows.is_empty() {
                self.entries.first()
            } else {
                let target = *cursor % rows.len();
                *cursor = cursor.wrapping_add(1);
                rows.get(target)
            };
            (entry, None)
        };
        let delay = self.delay;
        self.delay = if self.delay == 0 {
            SECOND
        } else {
            self.delay.saturating_mul(2)
        }
        .min(
            HOUR.saturating_mul(
                u64::try_from(connections)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            ),
        )
        .min(self.limits.max_backoff_micros)
        .min(u64::MAX - 1);
        self.next_check = now.saturating_add(delay.max(SECOND)).min(u64::MAX - 1);
        let Some(entry) = entry else {
            return Ok(None);
        };
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let fetch = Fetch {
            job: Job {
                domain: self.domain.clone(),
                serial,
            },
            uri: entry.data.uri.clone(),
            until: now
                .saturating_add(self.limits.operation_micros)
                .min(daemon_until)
                .min(u64::MAX - 1),
            advertiser,
            entry: entry.serial,
        };
        self.serial = serial;
        self.active = Some(fetch.clone());
        Ok(Some(fetch))
    }
    /// Abandon only a never-admitted original provider intent; no quality success.
    pub fn abandon(&mut self, job: &Job) -> Result<(), Error> {
        if self.active.as_ref().is_none_or(|f| &f.job != job) {
            return Err(Error::Stale);
        }
        self.active = None;
        Ok(())
    }
    /// Consume actual final observations from the original HTTP/HELLO-add job.
    pub fn finish(&mut self, job: &Job, outcome: DownloadOutcome, now: u64) -> Result<(), Error> {
        let fetch = self
            .active
            .as_ref()
            .filter(|f| &f.job == job)
            .ok_or(Error::Stale)?;
        let testing = fetch.advertiser.is_some();
        let serial = fetch.entry;
        let valid = outcome.complete && outcome.invalid == 0;
        let dirty = self.dirty.checked_add(1).ok_or(Error::Overflow)?;
        if testing {
            let candidate = self
                .candidate
                .as_ref()
                .filter(|candidate| candidate.entry.serial == serial)
                .ok_or(Error::Stale)?;
            if valid {
                let replace = match candidate.slot {
                    CandidateSlot::ReservedAppend => None,
                    CandidateSlot::ReplaceLearned => Some(
                        self.entries
                            .iter_mut()
                            .skip(self.configured)
                            .min_by_key(|entry| entry.data.quality)
                            .ok_or(Error::Capacity)?,
                    ),
                };
                let mut entry = self.candidate.take().ok_or(Error::Stale)?.entry;
                entry.data.times_used = 1;
                entry.data.last_used = now;
                entry.data.hello_count = outcome.verified;
                entry.data.quality = entry
                    .data
                    .quality
                    .saturating_add(100 + u64::from(outcome.verified));
                if let Some(existing) = replace {
                    *existing = entry
                } else {
                    self.entries.push(entry)
                }
            } else {
                self.candidate = None;
            }
        } else {
            let index = self
                .entries
                .iter()
                .position(|e| e.serial == serial)
                .ok_or(Error::Stale)?;
            let entry = &mut self.entries[index];
            entry.data.times_used = entry.data.times_used.saturating_add(1);
            entry.data.last_used = now;
            entry.data.hello_count = outcome.verified;
            entry.data.quality = if valid {
                entry
                    .data
                    .quality
                    .saturating_add(100 + u64::from(outcome.verified))
            } else {
                entry.data.quality.saturating_sub(100)
            };
        }
        self.active = None;
        self.dirty = dirty;
        Ok(())
    }
    /// Borrow only accepted, credential-free learned metadata for persistence.
    pub fn learned(&self) -> impl Iterator<Item = &Learned> {
        self.entries
            .iter()
            .skip(self.configured)
            .filter(|e| e.persist)
            .map(|e| &e.data)
    }
    /// Retire a failed original job without a coherent current clock. No success,
    /// new timestamp, or new provider/source authority is manufactured.
    pub fn retire_without_time(&mut self, job: &Job) -> Result<(), Error> {
        let fetch = self
            .active
            .as_ref()
            .filter(|f| &f.job == job)
            .ok_or(Error::Stale)?;
        let serial = fetch.entry;
        let testing = fetch.advertiser.is_some();
        let dirty = self.dirty.checked_add(1).ok_or(Error::Overflow)?;
        if testing {
            self.candidate = None
        } else if let Some(entry) = self.entries.iter_mut().find(|e| e.serial == serial) {
            entry.data.quality = entry.data.quality.saturating_sub(100);
            entry.data.times_used = entry.data.times_used.saturating_add(1)
        }
        self.active = None;
        self.dirty = dirty;
        Ok(())
    }
    /// Next original scheduling boundary, excluding caller-owned in-flight IO.
    pub fn next_check(&self) -> u64 {
        self.next_check
    }
    /// Configured native body cap.
    pub const fn body_limit(&self) -> usize {
        self.limits.body_bytes
    }
}

//! A bounded effect queue for a host-owned volatile DATACACHE backend.

mod replies;

use super::{
    Blocks, Limits, LocalOwner, OutputBytes, QueryId, Reply, ValidatedBlock, Validity,
    network::Peer,
    payloads::{Payloads, PreparedPayload},
};
use crate::path::{RecordedPath, verify_recorded};
use alloc::{collections::VecDeque, vec::Vec};
use core::num::{NonZeroU64, NonZeroUsize};
use gnunet_hash::hash512;
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque};
use gnunet_types::Error;
use gnunet_wire::official::{
    OwnedFrame,
    dht::{PATH_ELEMENT_LEN, Path, PathElement, RouteOptions},
};

/// Maximum work retained by the core before transfer to the host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheQueueLimits {
    /// Number of pending store or lookup actions.
    pub requests: NonZeroUsize,
    /// Sum of retained payload and path bytes in pending store actions.
    pub bytes: NonZeroUsize,
}

/// Backend lookup parameters. These carry no authority to emit a reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheLookup {
    /// Original exact key or the target of the approximate lookup.
    pub key: [u8; 64],
    /// Requested concrete type; zero selects any installed concrete type.
    pub kind: u32,
    /// Select the nearest distinct keys in increasing XOR distance.
    pub approximate: bool,
    /// Exclude rows whose expiration is strictly before this admission time.
    pub now: u64,
}

impl CacheLookup {
    pub(super) const fn exact(key: [u8; 64], kind: u32, now: u64) -> Self {
        Self {
            key,
            kind,
            approximate: false,
            now,
        }
    }

    pub(super) const fn for_peer(
        key: [u8; 64],
        kind: u32,
        options: RouteOptions,
        now: u64,
    ) -> Self {
        Self {
            approximate: options.contains(RouteOptions::FIND_APPROXIMATE),
            ..Self::exact(key, kind, now)
        }
    }
}

/// Volatile storage row. Store actions may share an immutable block with the
/// routing owner; fetched rows own their bytes and are checked before use.
pub struct CacheRow<Body = Vec<u8>> {
    /// DHT key associated with the concrete block.
    pub key: [u8; 64],
    /// Concrete BLOCK type.
    pub kind: u32,
    /// Original DHT routing options.
    pub options: u32,
    /// Official absolute microsecond expiration.
    pub expiration: u64,
    /// SHA-512 of the original payload.
    pub hash: [u8; 64],
    /// Original block bytes.
    pub payload: Body,
    /// Combined retained signed hops; cached replies treat these as PUT hops.
    pub put_path: Vec<u8>,
    /// Predecessor named by the first retained signature after truncation.
    pub truncated_peer: Option<[u8; 32]>,
    /// Local recipient of the last signature. Absent exactly when no hops remain.
    pub routing_identity: Option<[u8; 32]>,
}

impl<Body: AsRef<[u8]>> core::fmt::Debug for CacheRow<Body> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CacheRow")
            .field("kind", &self.kind)
            .field("expiration", &self.expiration)
            .field("payload_bytes", &self.payload.as_ref().len())
            .field("path_bytes", &self.put_path.len())
            .finish_non_exhaustive()
    }
}

impl CacheRow {
    /// Validate a retained row, then take its payload for the original reply.
    pub(super) fn take_validated(
        &mut self,
        lookup: CacheLookup,
        now: u64,
        scope: Scope,
        blocks: &mut impl Blocks,
    ) -> Result<Option<ValidatedBlock<'_, Vec<u8>>>, Error> {
        if self.expiration < now.max(lookup.now)
            || self.kind == 0
            || (lookup.kind != 0 && self.kind != lookup.kind)
            || (!lookup.approximate && self.key != lookup.key)
            || (self.put_path.is_empty() != self.routing_identity.is_none())
        {
            return Ok(None);
        }
        let Ok(mut put) = Path::new(&self.put_path) else {
            return Ok(None);
        };
        let mut options = self.options;
        let mut truncated = self.truncated_peer.as_ref();
        let truncated_flag = u32::from(RouteOptions::TRUNCATED.bits());
        let record_flag = u32::from(RouteOptions::RECORD_ROUTE.bits());
        if options & truncated_flag != 0 && options & record_flag == 0
            || (options & truncated_flag != 0) != truncated.is_some()
            || (!put.is_empty() && options & record_flag == 0)
        {
            return Ok(None);
        }
        let hash = hash512(&self.payload);
        if hash != self.hash {
            return Ok(None);
        }
        if let Some(recipient) = self.routing_identity.as_ref() {
            if verify_recorded(
                &hash,
                self.expiration,
                RecordedPath {
                    truncated,
                    put,
                    get: Path::empty(),
                },
                recipient,
            )
            .is_err()
            {
                return Ok(None);
            }
            if scope.identity.as_ref() != Some(recipient) {
                // The last signature named a different local successor. Keep
                // only the authenticated predecessor boundary of that path.
                truncated = put.elements().next_back().map(PathElement::signer);
                put = Path::empty();
                options |= truncated_flag;
            }
        }
        if blocks.validate(self.kind, &self.key, &self.payload, now)? != Validity::Valid {
            return Ok(None);
        }
        Ok(Some(ValidatedBlock {
            hash,
            reply: Reply {
                key: &self.key,
                kind: self.kind,
                options,
                expiration: self.expiration,
                payload: core::mem::take(&mut self.payload),
                put,
                get: Path::empty(),
                truncated,
            },
        }))
    }
}

impl CacheRow<OutputBytes> {
    fn retained_bytes(&self) -> usize {
        self.payload
            .retained_bytes()
            .saturating_add(self.put_path.capacity())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum CacheRecipient<'id> {
    Client(QueryId<'id>),
    Peer {
        peer: Peer<'id>,
        generation: NonZeroU64,
    },
}

/// One original lookup. Keep it in the core's caller while the backend runs.
#[derive(Debug)]
pub struct CacheRequest<'id> {
    pub(super) recipient: CacheRecipient<'id>,
    lookup: CacheLookup,
}

impl CacheRequest<'_> {
    /// Copy the parameter record for the backend worker.
    #[must_use]
    pub const fn lookup(&self) -> CacheLookup {
        self.lookup
    }
}

/// Next original operation transferred from the core to a bounded host queue.
#[derive(Debug)]
pub enum CacheAction<'id> {
    /// Best-effort insertion. No original PUT depends on a storage receipt.
    Store(CacheRow<OutputBytes>),
    /// Fetch a candidate set. Transfer results through the original request.
    Lookup(CacheRequest<'id>),
}

pub(super) struct ExternalCache<'id> {
    limits: CacheQueueLimits,
    queue: VecDeque<CacheAction<'id>>,
    bytes: usize,
    scope: Scope,
}

#[derive(Clone, Copy)]
pub(super) struct Scope {
    pub(super) limits: Limits,
    identity: Option<[u8; 32]>,
    path_limit: usize,
    path_budget: usize,
}

impl<'id> ExternalCache<'id> {
    pub(super) fn new(limits: CacheQueueLimits, block_limits: Limits) -> Result<Self, Error> {
        gnunet_resources::validate_array_capacity::<CacheAction<'id>>(limits.requests.get())?;
        gnunet_resources::validate_array_capacity::<CacheRow>(block_limits.cache_records)?;
        Ok(Self {
            limits,
            queue: VecDeque::new(),
            bytes: 0,
            scope: Scope {
                limits: block_limits,
                identity: None,
                path_limit: 0,
                path_budget: 0,
            },
        })
    }

    pub(super) fn set_routing_scope(
        &mut self,
        identity: [u8; 32],
        path_budget: usize,
        path_entries: usize,
    ) {
        self.scope.identity = Some(identity);
        self.scope.path_budget = path_budget;
        self.scope.path_limit = path_entries
            .saturating_mul(PATH_ELEMENT_LEN)
            .min(path_budget);
    }

    pub(super) const fn scope(&self) -> Scope {
        self.scope
    }

    pub(super) fn offer(&mut self, block: &ValidatedBlock<'_>) {
        let payload = block.reply.payload;
        self.offer_with(block, payload.len(), |_| {
            OwnedFrame::copy_from(payload).map(OutputBytes::owned)
        });
    }

    pub(super) fn offer_prepared(
        &mut self,
        block: &ValidatedBlock<'_, ()>,
        payload: &mut PreparedPayload,
        pool: &Payloads,
    ) {
        self.offer_with(block, payload.bytes(pool).len(), |room| {
            if let Ok(Some(shared)) = payload.try_share_pending(room) {
                return Ok(shared);
            }
            OwnedFrame::copy_from(payload.bytes(pool)).map(OutputBytes::owned)
        });
    }

    fn offer_with<Body>(
        &mut self,
        block: &ValidatedBlock<'_, Body>,
        payload_len: usize,
        prepare: impl FnOnce(usize) -> Result<OutputBytes, Error>,
    ) {
        let reply = &block.reply;
        let Some(path_bytes) = reply
            .put
            .as_bytes()
            .len()
            .checked_add(reply.get.as_bytes().len())
        else {
            return;
        };
        let room = self.limits.bytes.get() - self.bytes;
        if self.scope.limits.cache_records == 0
            || path_bytes > self.scope.path_limit
            || payload_len > self.scope.limits.cache_bytes
            || room
                .checked_sub(path_bytes)
                .is_none_or(|room| payload_len > room)
            || try_reserve_bounded_deque(&mut self.queue, self.limits.requests.get(), 1).is_err()
        {
            return;
        }
        let Ok(put_path) = block.retain_path() else {
            return;
        };
        let Some(room_for_payload) = room.checked_sub(put_path.capacity()) else {
            return;
        };
        if payload_len > room_for_payload {
            return;
        }
        let Ok(payload) = prepare(room_for_payload) else {
            return;
        };
        let row = CacheRow {
            key: *reply.key,
            kind: reply.kind,
            options: reply.options,
            expiration: reply.expiration,
            hash: block.hash,
            payload,
            put_path,
            truncated_peer: reply.truncated.copied(),
            routing_identity: if path_bytes == 0 {
                None
            } else {
                self.scope.identity
            },
        };
        let charge = row.retained_bytes();
        if charge <= room {
            self.bytes += charge;
            self.queue.push_back(CacheAction::Store(row));
        }
    }

    pub(super) fn lookup(&mut self, lookup: CacheLookup, recipient: CacheRecipient<'id>) {
        if self.scope.limits.cache_records != 0
            && try_reserve_bounded_deque(&mut self.queue, self.limits.requests.get(), 1).is_ok()
        {
            self.queue
                .push_back(CacheAction::Lookup(CacheRequest { recipient, lookup }));
        }
    }

    fn take(&mut self) -> Option<CacheAction<'id>> {
        let action = self.queue.pop_front()?;
        if let CacheAction::Store(row) = &action {
            self.bytes -= row.retained_bytes();
        }
        reclaim_sparse_deque(&mut self.queue);
        Some(action)
    }
}

impl<'id> LocalOwner<'id> {
    /// Transfer the next cache action without waiting for the storage backend.
    pub(super) fn take_cache_action(&mut self) -> Option<CacheAction<'id>> {
        while let Some(action) = self.external_cache.as_mut()?.take() {
            if let CacheAction::Lookup(CacheRequest {
                recipient: CacheRecipient::Client(query),
                ..
            }) = &action
                && self.query(*query).is_none()
            {
                continue;
            }
            return Some(action);
        }
        None
    }
}

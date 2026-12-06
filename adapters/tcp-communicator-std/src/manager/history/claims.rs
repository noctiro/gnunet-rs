//! Index original replay claims independently of the socket and MQ lifetimes.
use crate::{
    history::{ReplayHistory, ReplayTask},
    manager::{
        Key, check_limit,
        sessions::{Edit, Sessions},
    },
};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_tcp_communicator_core::session::{ReplayKind, Ticket};
use gnunet_types::Error;
use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroU32,
};

#[derive(Clone, Copy)]
pub(in crate::manager) struct Store<'a> {
    pub(in crate::manager) rid: u32,
    pub(in crate::manager) ticket: Ticket<'a>,
    pub(in crate::manager) canceled: bool,
}

#[derive(Clone, Copy)]
pub(in crate::manager) enum Remote<'a> {
    Scan(Ticket<'a>),
    AwaitStore,
    Store(Store<'a>),
    Drained,
}

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(transparent)]
pub(in crate::manager) struct ReplayClaimId(NonZeroU32);

enum Retirement {
    Live,
    Needed,
    Requested,
    Retired,
}

struct Claim<'a> {
    task: ReplayTask,
    remote: Remote<'a>,
    retirement: Retirement,
}

impl Claim<'_> {
    fn belongs_to(&self, session: Key, epoch: u64) -> bool {
        self.task.session().key == session && self.task.peerstore_epoch() == epoch
    }

    fn request(&mut self, ready: &mut VecDeque<NonZeroU32>) {
        if matches!(self.retirement, Retirement::Live) {
            self.retirement = Retirement::Needed;
            ready.push_back(self.task.scan_id());
        }
    }

    fn drain(&mut self, ready: &mut VecDeque<NonZeroU32>) {
        if matches!(
            std::mem::replace(&mut self.remote, Remote::Drained),
            Remote::Drained
        ) {
            return;
        }
        if matches!(self.retirement, Retirement::Retired) {
            ready.push_back(self.task.scan_id());
        } else {
            self.request(ready);
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Families([Option<NonZeroU32>; 3]);

impl Families {
    fn index(kind: ReplayKind) -> usize {
        match kind {
            ReplayKind::Handshake => 0,
            ReplayKind::Acknowledgement => 1,
            ReplayKind::Rekey => 2,
        }
    }

    fn scans(self) -> impl Iterator<Item = NonZeroU32> {
        self.0.into_iter().flatten()
    }
}

pub(in crate::manager) struct Claims<'a> {
    original: HashMap<NonZeroU32, Claim<'a>>,
    // One scanner or unreturned STORE per verified peer and key family.
    remote: HashMap<[u8; 32], Families>,
    stores: HashMap<u32, NonZeroU32>,
    ready: VecDeque<NonZeroU32>,
    limit: usize,
}

impl<'a> Claims<'a> {
    pub(in crate::manager) fn new(limit: usize) -> Result<Self, Error> {
        check_limit::<Claim<'a>>(limit)?;
        Ok(Self {
            original: HashMap::new(),
            remote: HashMap::new(),
            stores: HashMap::new(),
            ready: VecDeque::new(),
            limit,
        })
    }

    pub(in crate::manager) fn into_empty<'next>(self) -> Claims<'next> {
        debug_assert!(self.is_empty());
        Claims {
            original: HashMap::new(),
            remote: self.remote,
            stores: self.stores,
            ready: self.ready,
            limit: self.limit,
        }
    }

    pub(in crate::manager) fn is_empty(&self) -> bool {
        self.original.is_empty()
    }

    pub(in crate::manager) fn release_storage(&mut self) {
        debug_assert!(self.is_empty());
        self.original = HashMap::new();
        self.remote = HashMap::new();
        self.stores = HashMap::new();
        self.ready = VecDeque::new();
    }

    fn remote_id(&self, peer: EddsaPublicKey, kind: ReplayKind) -> Option<NonZeroU32> {
        self.remote.get(peer.as_bytes())?.0[Families::index(kind)]
    }

    pub(in crate::manager) fn reserve(
        &mut self,
        task: ReplayTask,
    ) -> Result<ScanAdmission<'_, 'a>, Error> {
        let live = self.original.len();
        if live >= self.limit {
            return Err(Error::WouldBlock);
        }
        match self.remote.get(task.peer().as_bytes()) {
            Some(families) if families.0[Families::index(task.kind())].is_some() => {
                return Err(Error::WouldBlock);
            }
            Some(_) => {}
            None => self.remote.try_reserve(1).map_err(|_| Error::Capacity)?,
        }
        self.original.try_reserve(1).map_err(|_| Error::Capacity)?;
        // Every admitted claim can enter the queue once without allocating.
        let required = live + 1;
        if self.ready.capacity() < required {
            self.ready
                .try_reserve(required - self.ready.len())
                .map_err(|_| Error::Capacity)?;
        }
        Ok(ScanAdmission { claims: self, task })
    }

    pub(in crate::manager) fn active(
        &self,
        peer: EddsaPublicKey,
        kind: ReplayKind,
        session: Key,
        epoch: u64,
    ) -> Option<(&ReplayTask, Remote<'a>)> {
        let claim = self.original.get(&self.remote_id(peer, kind)?)?;
        claim
            .belongs_to(session, epoch)
            .then_some((&claim.task, claim.remote))
    }

    pub(in crate::manager) fn scan(
        &self,
        rid: u32,
        epoch: u64,
    ) -> Option<(&ReplayTask, Ticket<'a>)> {
        let claim = self.original.get(&NonZeroU32::new(rid)?)?;
        match claim.remote {
            Remote::Scan(ticket) if claim.task.peerstore_epoch() == epoch => {
                Some((&claim.task, ticket))
            }
            _ => None,
        }
    }

    pub(in crate::manager) fn end_scan(&mut self, scan: NonZeroU32) -> Result<(), Error> {
        let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
        if !matches!(claim.remote, Remote::Scan(_)) {
            return Err(Error::Stale);
        }
        claim.remote = Remote::AwaitStore;
        Ok(())
    }

    pub(in crate::manager) fn reserve_store(
        &mut self,
        peer: EddsaPublicKey,
        kind: ReplayKind,
        session: Key,
        epoch: u64,
    ) -> Result<StoreAdmission<'_, 'a>, Error> {
        let scan = self.remote_id(peer, kind).ok_or(Error::Stale)?;
        let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
        if !claim.belongs_to(session, epoch) || !matches!(claim.remote, Remote::AwaitStore) {
            return Err(Error::Stale);
        }
        self.stores.try_reserve(1).map_err(|_| Error::Capacity)?;
        Ok(StoreAdmission {
            claim,
            stores: &mut self.stores,
        })
    }

    pub(in crate::manager) fn stored(
        &self,
        rid: u32,
        epoch: u64,
    ) -> Option<(&ReplayTask, Store<'a>)> {
        let claim = self.original.get(self.stores.get(&rid)?)?;
        match claim.remote {
            Remote::Store(store) if claim.task.peerstore_epoch() == epoch => {
                Some((&claim.task, store))
            }
            _ => None,
        }
    }

    pub(in crate::manager) fn cancel_store(&mut self, scan: NonZeroU32) -> Result<(), Error> {
        let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
        let Remote::Store(store) = &mut claim.remote else {
            return Err(Error::Stale);
        };
        store.canceled = true;
        Ok(())
    }

    pub(in crate::manager) fn drain(&mut self, scan: NonZeroU32) -> Result<(), Error> {
        let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
        if matches!(claim.remote, Remote::Drained) {
            return Ok(());
        }
        let peer = claim.task.peer();
        let families = self.remote.get_mut(peer.as_bytes()).ok_or(Error::Stale)?;
        let family = &mut families.0[Families::index(claim.task.kind())];
        if *family != Some(scan) {
            return Err(Error::Stale);
        }
        *family = None;
        if families.scans().next().is_none() {
            let _removed = self.remote.remove(peer.as_bytes());
        }
        if let Remote::Store(store) = claim.remote {
            let previous = self.stores.remove(&store.rid);
            debug_assert_eq!(previous, Some(scan));
        }
        claim.drain(&mut self.ready);
        Ok(())
    }

    pub(in crate::manager) fn request_close(
        &mut self,
        ReplayClaimId(scan): ReplayClaimId,
    ) -> Result<(), Error> {
        let witness = self.original.get(&scan).ok_or(Error::Conflict)?;
        let session = witness.task.session().key;
        let peer = witness.task.peer();
        if let Some(families) = self.remote.get(peer.as_bytes()).copied() {
            for scan in families.scans() {
                if let Some(claim) = self.original.get_mut(&scan)
                    && claim.task.session().key == session
                {
                    claim.request(&mut self.ready);
                }
            }
        }
        Ok(())
    }

    fn remaining_remote(&self, session: Key, peer: EddsaPublicKey) -> Option<ReplayClaimId> {
        self.remote
            .get(peer.as_bytes())?
            .scans()
            .find(|scan| {
                self.original
                    .get(scan)
                    .is_some_and(|claim| claim.task.session().key == session)
            })
            .map(ReplayClaimId)
    }

    pub(in crate::manager) fn drain_awaiting_store(
        &mut self,
        session: Key,
        peer: EddsaPublicKey,
    ) -> Result<(), Error> {
        if let Some(families) = self.remote.get(peer.as_bytes()).copied() {
            for scan in families.scans() {
                if self.original.get(&scan).is_some_and(|claim| {
                    claim.task.session().key == session
                        && matches!(claim.remote, Remote::AwaitStore)
                }) {
                    self.drain(scan)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::manager) fn poll_ready(
        &mut self,
        peers: &mut Sessions<'a>,
        ports: &mut impl ReplayHistory,
    ) -> Result<bool, Error> {
        // One scan-only retirement can be blocked while the same worker can
        // still cancel an in-flight write belonging to another original.
        for _ in 0..self.ready.len() {
            let scan = *self.ready.front().ok_or(Error::Conflict)?;
            let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
            match claim.retirement {
                Retirement::Needed => match ports.retire_history(&claim.task) {
                    Ok(()) => claim.retirement = Retirement::Requested,
                    Err(Error::WouldBlock) => {
                        self.ready.rotate_left(1);
                        continue;
                    }
                    Err(error) => return Err(error),
                },
                Retirement::Retired if matches!(claim.remote, Remote::Drained) => {
                    let session = claim.task.session().key;
                    let peer = claim.task.peer();
                    peers
                        .get_mut(session)?
                        .release_replay(ReplayClaimId(scan), || {
                            self.remaining_remote(session, peer)
                        })?;
                    let _original = self.original.remove(&scan);
                }
                _ => return Err(Error::Conflict),
            }
            let _completed = self.ready.pop_front();
            return Ok(true);
        }
        Ok(false)
    }

    pub(in crate::manager) fn retired(&mut self, task: ReplayTask) -> Result<(), Error> {
        let scan = task.scan_id();
        let claim = self.original.get_mut(&scan).ok_or(Error::Stale)?;
        if !matches!(claim.retirement, Retirement::Requested) || claim.task != task {
            return Err(Error::Stale);
        }
        claim.retirement = Retirement::Retired;
        if matches!(claim.remote, Remote::Drained) {
            self.ready.push_back(scan);
        }
        Ok(())
    }

    pub(super) fn for_each_remote(&self, mut visit: impl FnMut(&ReplayTask, Remote<'a>)) {
        for scan in self.remote.values().flat_map(|families| families.scans()) {
            let claim = &self.original[&scan];
            visit(&claim.task, claim.remote);
        }
    }

    pub(super) fn drain_all(&mut self, mut visit: impl FnMut(&ReplayTask, Remote<'a>)) {
        for scan in self.remote.values().flat_map(|families| families.scans()) {
            if let Some(claim) = self.original.get_mut(&scan) {
                visit(&claim.task, claim.remote);
                claim.drain(&mut self.ready);
            }
        }
        self.remote.clear();
        self.stores.clear();
    }
}

pub(in crate::manager) struct ScanAdmission<'q, 'a> {
    claims: &'q mut Claims<'a>,
    task: ReplayTask,
}

impl<'a> ScanAdmission<'_, 'a> {
    pub(in crate::manager) fn task(&self) -> &ReplayTask {
        &self.task
    }

    pub(in crate::manager) fn admit(self, peer: &mut Edit<'_, 'a>, ticket: Ticket<'a>) {
        debug_assert_eq!(peer.key(), self.task.session().key);
        let id = self.task.scan_id();
        let family = &mut self
            .claims
            .remote
            .entry(*self.task.peer().as_bytes())
            .or_default()
            .0[Families::index(self.task.kind())];
        debug_assert!(family.is_none());
        *family = Some(id);
        let previous = self.claims.original.insert(
            id,
            Claim {
                task: self.task,
                remote: Remote::Scan(ticket),
                retirement: Retirement::Live,
            },
        );
        debug_assert!(previous.is_none());
        peer.retain_replay(ReplayClaimId(id));
    }
}

pub(in crate::manager) struct StoreAdmission<'q, 'a> {
    claim: &'q mut Claim<'a>,
    stores: &'q mut HashMap<u32, NonZeroU32>,
}

impl<'a> StoreAdmission<'_, 'a> {
    pub(in crate::manager) fn task(&self) -> &ReplayTask {
        &self.claim.task
    }

    pub(in crate::manager) fn admit(self, store: Store<'a>) {
        self.claim.remote = Remote::Store(store);
        let previous = self.stores.insert(store.rid, self.claim.task.scan_id());
        debug_assert!(previous.is_none());
    }
}

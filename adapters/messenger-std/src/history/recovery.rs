//! Decode from the original under its writer lease before publishing recovered history.

use super::{
    Error, Fault,
    pages::{Counts, Pages, SelectedPage},
};
use crate::core::{
    self, ArchiveRead, Core,
    archive::{CachedGraphPage, GraphPageIdentity, Recovered, StagedRecovery},
};
use gnunet_snapshot_host::backend::{self, Namespace, ObjectLimits, RecoveryBody, Store};
use std::{num::NonZeroU64, path::Path};

pub(super) const OBJECT_LIMITS: ObjectLimits = ObjectLimits {
    count: 1024,
    bytes: 4 * 1024 * 1024,
    total_bytes: 1024 * 1024 * 1024,
};

// ObjectId pins each history page to the exact directory and root.
pub(super) const PAGE_NAMESPACE: [u8; 16] = *b"GNMSG002-GMSPAG5";

struct Source<'body, 'file> {
    body: &'body mut RecoveryBody<'file>,
    failure: Option<backend::Failure>,
}

impl ArchiveRead for Source<'_, '_> {
    fn generation(&self) -> NonZeroU64 {
        self.body.generation()
    }

    fn remaining(&self) -> usize {
        self.body.remaining()
    }

    fn read_exact(&mut self, out: &mut [u8]) -> Result<(), core::Error> {
        self.body.read_exact(out).map_err(|error| {
            self.failure = Some(error);
            Fault::Storage.into()
        })
    }
}

pub(super) struct Opened<'id> {
    pub(super) store: Store,
    pub(super) core: Core<'id>,
    pub(super) historical_peer: Option<[u8; 32]>,
    pub(super) pages: Pages,
    pub(super) directory_sync: backend::DirectorySync,
}

pub(super) fn open<'id>(
    instance: &'id mut core::Instance,
    directory: &Path,
    limits: core::Limits,
    profile: core::wire::profile::Profile,
    maximum: usize,
) -> Result<Opened<'id>, Error> {
    let mut instance = Some(instance);
    let (store, loaded) = Store::open_selected_decoded(
        Namespace::Messenger,
        directory,
        backend::Limits {
            body_bytes: maximum,
        },
        OBJECT_LIMITS,
        |body| -> Result<_, Error> {
            let instance = instance.take().ok_or(Fault::Conflict)?;
            let mut source = Source {
                body,
                failure: None,
            };
            let staged =
                Core::stage_archive_recovery(instance, &mut source, limits, profile, maximum);
            if let Some(failure) = source.failure {
                return Err(failure.into());
            }
            Ok(staged?)
        },
    )?;
    let generation = NonZeroU64::new(loaded.generation());
    let created = loaded.created_directory();
    let directory_sync = loaded.directory_sync();
    let (core, historical_peer, mut pages) = match (loaded.into_body(), generation, instance) {
        (Some(staged), Some(generation), None) => {
            let (recovered, pages) = accept_selected(&store, staged, generation, limits)?;
            let (core, _, peer) = recovered.into_parts();
            (core, peer, pages)
        }
        (None, None, Some(instance)) if created => (
            Core::new(instance, core::Mode::Service, limits, profile)?,
            None,
            Pages::default(),
        ),
        _ => return Err(Fault::OutcomeUnknown.into()),
    };
    if let Some(generation) = generation {
        pages.checkpoint(generation, historical_peer);
    }
    Ok(Opened {
        store,
        core,
        historical_peer,
        pages,
        directory_sync,
    })
}

fn accept_selected<'id>(
    store: &Store,
    staged: StagedRecovery<'id>,
    generation: NonZeroU64,
    limits: core::Limits,
) -> Result<(Recovered<'id>, Pages), Error> {
    let mut objects = store.selected_objects()?.peekable();
    if objects.peek().is_none() {
        return Ok((staged.accept(generation)?, Pages::default()));
    }

    let mut recovery = staged.index_pages(generation, PAGE_NAMESPACE)?;
    let mut selected = Vec::new();
    for object in objects {
        let bytes = store.read_object(&object)?;
        let prefix = GraphPageIdentity::read_prefix(&bytes)?;
        let identity = GraphPageIdentity::new(PAGE_NAMESPACE, *prefix.room(), object.emission(), 0);
        let cached = CachedGraphPage::open(bytes, identity, limits)?;
        let page = cached.borrow();
        let reserved = page.reserved_bytes()?;
        let rows = Counts {
            messages: page.len(),
            sessions: page.session_count(),
        };
        recovery = recovery.add_checked_page(page)?;
        selected.try_reserve(1).map_err(|_| Fault::Capacity)?;
        selected.push(SelectedPage {
            identity,
            object,
            reserved,
            rows,
        });
    }
    let (recovered, index) = recovery.accept()?;
    Ok((recovered, Pages::recovered(index, selected)?))
}

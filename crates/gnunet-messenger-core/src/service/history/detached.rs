//! Deferred access to indexed originals answering an authenticated REQUEST.

use super::{HistoryRead, ServiceRequestAuthority, may_read};
use crate::{
    CommittedServiceOriginal, Core, Error, Source,
    archive::{CommittedRoomHistory, GraphOriginal},
};
use gnunet_types::Error as Fault;

/// One selected detached reply bound to the original live signed REQUEST.
/// The token identifies a candidate; recheck it before lending original bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ServiceDetachedAnswer<'id> {
    request: ServiceRequestAuthority<'id>,
    original: GraphOriginal,
}

impl<'id> ServiceDetachedAnswer<'id> {
    pub(super) const fn new(
        request: ServiceRequestAuthority<'id>,
        original: GraphOriginal,
    ) -> Self {
        Self { request, original }
    }

    /// Live source that supplied and authorized the original REQUEST.
    #[must_use]
    pub const fn source(self) -> Source<'id> {
        self.request.source()
    }

    /// Original signed request whose working authority must survive the read.
    #[must_use]
    pub const fn request(self) -> ServiceRequestAuthority<'id> {
        self.request
    }

    /// Coordinates observed at selection. A newer cut can change the page.
    #[must_use]
    pub const fn selected(self) -> GraphOriginal {
        self.original
    }
}

impl core::fmt::Debug for ServiceDetachedAnswer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServiceDetachedAnswer")
            .field("selected", &self.original)
            .finish_non_exhaustive()
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Revalidate a detached answer against the current source, session and
    /// graph. The original request and sequence remain the same if the page
    /// is replaced to edit another message. Tombstones have no read location.
    ///
    /// # Errors
    /// Propagates inconsistent attribution or graph metadata.
    pub fn service_detached_answer_location(
        &self,
        answer: ServiceDetachedAnswer<'id>,
        archive: CommittedRoomHistory<'_, '_>,
    ) -> Result<Option<GraphOriginal>, Error> {
        let request = match self.resolve_request(answer.request, Some(archive)) {
            Ok(request) => request,
            Err(Error::Permission)
            | Err(Error::Protocol(Fault::NotFound | Fault::NotReady | Fault::StaleGeneration)) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let room = self.rooms.get(answer.source().room)?;
        let hash = answer.original.hash();
        if room.find_node(hash).is_some() {
            return Ok(None);
        }
        let Some(current) = archive
            .detached_original_location(hash)
            .filter(|current| current.sequence() == answer.original.sequence())
        else {
            return Ok(None);
        };
        let (kind, _) = archive.detached_layout(hash)?.ok_or(Fault::Conflict)?;
        Ok(may_read(request.bounds, kind, current.sequence().get()).then_some(current))
    }

    /// Read one deferred reply after the owner lends the currently selected
    /// object's bytes. Rechecks the original authority before framing it.
    ///
    /// # Errors
    /// Refuses a missing or mismatched selected read and propagates a graph or
    /// attribution error.
    pub fn read_service_detached_answer<'a>(
        &self,
        answer: ServiceDetachedAnswer<'id>,
        mut archive: CommittedRoomHistory<'a, '_>,
    ) -> Result<Option<CommittedServiceOriginal<'a>>, Error> {
        let Some(current) = self.service_detached_answer_location(answer, archive)? else {
            return Ok(None);
        };
        let at = archive
            .locate(current.hash())?
            .ok_or(Fault::StaleGeneration)?;
        let original = archive.original(at)?.ok_or(Fault::StaleGeneration)?;
        if original.hash() != current.hash() {
            return Err(Error::AttributionConflict);
        }
        Ok(Some(original))
    }
}

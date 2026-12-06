//! Checked REGEX result metadata and the receive storage it describes.
use super::Client;
use crate::{
    Epoch, Error, Job, ResultView,
    ipc::{RESULT_PREFIX, SearchResult},
};
use gnunet_service_runtime::framing::{FrameInput, OwnedFrame};
use gnunet_types::Error as ProtocolError;

#[derive(Clone, Copy, Debug)]
pub(super) struct ReadyResult {
    observed_at: u64,
    peer: [u8; 32],
    get_len: usize,
}

impl ReadyResult {
    pub(super) fn decode(
        frame: &[u8],
        observed_at: u64,
        path_limit: usize,
    ) -> Result<Self, ProtocolError> {
        let result = SearchResult::decode(frame)?;
        if result.get_path.len() + result.put_path.len() > path_limit {
            return Err(ProtocolError::Capacity);
        }
        Ok(Self {
            observed_at,
            peer: result.peer,
            get_len: result.get_path.len(),
        })
    }

    // This descriptor is paired with the same immutable paths that decode checked,
    // whether they still live in the original frame or in an owned result.
    fn paths(self, bytes: &[u8]) -> SearchResult<'_> {
        let (get_path, put_path) = bytes.as_chunks::<32>().0.split_at(self.get_len);
        SearchResult {
            peer: self.peer,
            get_path,
            put_path,
        }
    }
}

/// Owned GET/PUT paths with the original search and source identities.
#[derive(Debug)]
pub struct OwnedResult<'id> {
    job: Job<'id>,
    epoch: Epoch<'id>,
    ordinal: u64,
    ready: ReadyResult,
    paths: OwnedFrame,
}

impl<'id> OwnedResult<'id> {
    /// Borrow the original peer and GET/PUT paths without copying them.
    #[must_use]
    pub fn view(&self) -> ResultView<'_, 'id> {
        ResultView {
            job: self.job,
            epoch: self.epoch,
            ordinal: self.ordinal,
            observed_at: self.ready.observed_at,
            result: self.ready.paths(self.paths.bytes()),
        }
    }
}

fn retain_paths(mut input: FrameInput<'_>) -> Result<OwnedFrame, ProtocolError> {
    let frame_len = input.bytes().len();
    if frame_len == RESULT_PREFIX {
        return Ok(OwnedFrame::new(Vec::new()));
    }
    input.skip_prefix(RESULT_PREFIX)?;
    // Charge any hidden prefix and spare capacity to the original frame extent.
    // Borrowed cache input falls back to a compact copy of just the path bytes.
    input.try_retain(frame_len)
}

impl<'id> Client<'id> {
    pub(super) fn result(&self) -> Result<Option<ResultView<'_, 'id>>, Error> {
        let Some(ready) = self.ready_result else {
            return Ok(None);
        };
        let frame = self
            .channel
            .framing()
            .and_then(|framed| framed.frame())
            .ok_or(ProtocolError::Stale)?;
        Ok(Some(ResultView {
            job: self.scope.job(),
            epoch: self.epoch.ok_or(ProtocolError::Stale)?,
            ordinal: self.ordinal,
            observed_at: ready.observed_at,
            result: ready.paths(&frame[RESULT_PREFIX..]),
        }))
    }

    pub(super) fn release_result(&mut self) -> Result<(), Error> {
        if self.ready_result.is_none() {
            return Err(ProtocolError::NotReady.into());
        }
        if !self
            .channel
            .framing_mut()
            .ok_or(ProtocolError::Stale)?
            .release_frame()
        {
            return Err(ProtocolError::Stale.into());
        }
        self.ready_result = None;
        Ok(())
    }

    pub(super) fn take_result(&mut self) -> Result<Option<OwnedResult<'id>>, Error> {
        let Some(ready) = self.ready_result else {
            return Ok(None);
        };
        let epoch = self.epoch.ok_or(ProtocolError::Stale)?;
        let framed = self.channel.framing_mut().ok_or(ProtocolError::Stale)?;
        let paths = framed
            .with_frame_input(retain_paths)
            .ok_or(ProtocolError::Stale)??;
        // A detached allocation has already advanced the reader. Otherwise the
        // original cache remains ready until the compact copy has succeeded.
        framed.release_frame();
        self.ready_result = None;
        Ok(Some(OwnedResult {
            job: self.scope.job(),
            epoch,
            ordinal: self.ordinal,
            ready,
            paths,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_wire::official::FrameBuffer;

    #[test]
    fn retention_checks_path_budget_and_preserves_paths_through_cache_reuse()
    -> Result<(), ProtocolError> {
        let result = SearchResult {
            peer: [7; 32],
            get_path: &[[8; 32]],
            put_path: &[[9; 32], [10; 32]],
        };
        let mut cache = [0; RESULT_PREFIX + 3 * size_of::<[u8; 32]>()];
        result.encode(&mut cache)?;
        assert!(matches!(
            ReadyResult::decode(&cache, 1, 2),
            Err(ProtocolError::Capacity)
        ));
        let ready = ReadyResult::decode(&cache, 1, 3)?;
        let owned = retain_paths(cache.as_slice().into())?;
        assert_eq!(owned.len(), cache.len() - RESULT_PREFIX);
        assert!(owned.retained_bytes() <= cache.len());
        cache.fill(0);
        assert_eq!(ready.paths(owned.bytes()), result);
        Ok(())
    }

    #[test]
    fn retention_moves_exact_backing_but_copies_when_headroom_exceeds_budget()
    -> Result<(), ProtocolError> {
        let path = [[7; 32]; 128];
        let result = SearchResult {
            peer: [9; 32],
            get_path: &path,
            put_path: &[],
        };
        let frame_len = RESULT_PREFIX + size_of_val(&path);
        let mut exact = FrameBuffer::zeroed(frame_len, 0)?;
        result.encode(exact.bytes_mut())?;
        let ready = ReadyResult::decode(exact.bytes(), 1, path.len())?;
        let original = exact.bytes()[RESULT_PREFIX..].as_ptr();
        let owned = retain_paths(exact.input())?;
        assert!(exact.bytes().is_empty());
        assert_eq!(owned.bytes().as_ptr(), original);
        assert_eq!(owned.retained_bytes(), frame_len);

        let mut oversized = FrameBuffer::zeroed(frame_len, 512)?;
        result.encode(oversized.bytes_mut())?;
        let compact = retain_paths(oversized.input())?;
        assert!(!oversized.bytes().is_empty());
        assert!(compact.retained_bytes() < frame_len);
        assert_eq!(ready.paths(owned.bytes()), result);
        assert_eq!(ready.paths(compact.bytes()), result);
        Ok(())
    }
}

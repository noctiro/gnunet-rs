//! Borrowed and transferable views of an original allocation.

use super::{FrameBuffer, OwnedFrame};
use core::{
    fmt, mem,
    ops::{Range, RangeInclusive},
};
use gnunet_types::Error;
use zeroize::Zeroize;

/// One complete input frame, optionally backed by a transferable allocation.
///
/// Framing and role checks still belong to the receiver. Borrow the wire bytes
/// for validation, then take the backing buffer only after admission.
pub struct FrameInput<'a>(InputStorage<'a>);

enum InputStorage<'a> {
    Borrowed(&'a [u8]),
    Transferable {
        owner: &'a mut FrameBuffer,
        skip: usize,
    },
}

struct PrefixDraft<'a> {
    bytes: &'a mut [u8],
    uncommitted: usize,
}

impl Drop for PrefixDraft<'_> {
    fn drop(&mut self) {
        if self.uncommitted != 0 {
            self.bytes[..self.uncommitted].zeroize();
        }
    }
}

impl<'a> FrameInput<'a> {
    pub(super) fn from_owner(owner: &'a mut FrameBuffer) -> Self {
        if owner.is_empty() {
            return Self::from(&[][..]);
        }
        Self(InputStorage::Transferable { owner, skip: 0 })
    }

    /// Read the current wire bytes, excluding headroom and any skipped prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            InputStorage::Borrowed(bytes) => bytes,
            InputStorage::Transferable { owner, skip } => &owner.bytes()[*skip..],
        }
    }

    pub(crate) fn into_bytes(self) -> &'a [u8] {
        match self.0 {
            InputStorage::Borrowed(bytes) => bytes,
            InputStorage::Transferable { owner, skip } => &owner.bytes()[skip..],
        }
    }

    /// Select the inner suffix while keeping any transferable backing storage.
    ///
    /// # Errors
    ///
    /// Returns `Error::Truncated` without changing the view if no suffix remains.
    pub fn skip_prefix(&mut self, bytes: usize) -> Result<(), Error> {
        if bytes >= self.bytes().len() {
            return Err(Error::Truncated);
        }
        match &mut self.0 {
            InputStorage::Borrowed(input) => *input = &input[bytes..],
            InputStorage::Transferable { skip, .. } => *skip += bytes,
        }
        Ok(())
    }

    /// Detach an exact backing buffer with an allowed wire offset and capacity.
    /// Success empties this view. Refusal leaves the original bytes unchanged.
    pub fn take_buffer(
        &mut self,
        allowed_headroom: RangeInclusive<usize>,
        capacity_limit: usize,
    ) -> Option<FrameBuffer> {
        let (owner, start) = self.compact_backing(capacity_limit)?;
        if !allowed_headroom.contains(&start) {
            return None;
        }
        let frame = detach(owner, start);
        self.0 = InputStorage::Borrowed(&[]);
        Some(frame)
    }

    /// Keep the original bytes, moving bounded backing when available.
    ///
    /// # Errors
    ///
    /// Allocation and capacity errors leave the input unchanged.
    pub fn try_retain(&mut self, capacity_limit: usize) -> Result<OwnedFrame, Error> {
        self.try_retain_with(capacity_limit, |_, _| Ok(()))
            .map(|(frame, ())| frame)
    }

    /// Prepare admission with a bounded immutable owner for the original bytes.
    ///
    /// A transferable allocation that fits the limit moves after `admit`
    /// succeeds. Otherwise a compact copy is prepared before admission, and
    /// the input remains in place. `admit` receives the visible bytes and
    /// the actual retained capacity of the offered backing, including any
    /// hidden headroom and unused capacity. Both backing paths honor the limit.
    ///
    /// # Errors
    ///
    /// Capacity and admission errors leave the original input unchanged.
    pub fn try_retain_with<T>(
        &mut self,
        capacity_limit: usize,
        admit: impl FnOnce(&[u8], usize) -> Result<T, Error>,
    ) -> Result<(OwnedFrame, T), Error> {
        if let Some((owner, start)) = self.backing_within(capacity_limit) {
            let admitted = admit(&owner.buffer[start..], owner.retained_bytes())?;
            let frame = detach(owner, start);
            self.0 = InputStorage::Borrowed(&[]);
            return Ok((frame.freeze(), admitted));
        }
        let bytes = self.bytes();
        if bytes.len() > capacity_limit {
            return Err(Error::Capacity);
        }
        let frame = OwnedFrame::copy_from(bytes)?;
        let retained = frame.retained_bytes();
        if retained > capacity_limit {
            return Err(Error::Capacity);
        }
        let admitted = admit(frame.bytes(), retained)?;
        Ok((frame, admitted))
    }

    /// Detach the allocation and expose zeroed space immediately before its
    /// original wire bytes. Refusal leaves the original input unchanged.
    pub fn take_buffer_with_prefix(
        &mut self,
        prefix_len: usize,
        capacity_limit: usize,
    ) -> Option<FrameBuffer> {
        let mut frame = self.take_buffer(prefix_len..=usize::MAX, capacity_limit)?;
        frame.start -= prefix_len;
        frame.bytes_mut()[..prefix_len].zeroize();
        Some(frame)
    }

    /// Prepare a draft in leading space and detach the allocation on success.
    ///
    /// The callback receives the requested prefix followed by the original
    /// bytes. It runs only if the allocation has the space and fits the limit.
    ///
    /// # Errors
    ///
    /// If the callback refuses or unwinds, the draft prefix is wiped and the
    /// input keeps ownership. The callback must leave the original bytes intact
    /// in either case.
    pub fn try_take_buffer_with_prefix<T, E>(
        &mut self,
        prefix_len: usize,
        capacity_limit: usize,
        prepare: impl FnOnce(&mut [u8]) -> Result<T, E>,
    ) -> Result<Option<(FrameBuffer, T)>, E> {
        let Some((owner, headroom)) = self.compact_backing(capacity_limit) else {
            return Ok(None);
        };
        let Some(start) = headroom.checked_sub(prefix_len) else {
            return Ok(None);
        };
        let prepared = {
            let mut draft = PrefixDraft {
                bytes: &mut owner.buffer[start..],
                uncommitted: prefix_len,
            };
            let prepared = prepare(draft.bytes)?;
            draft.uncommitted = 0;
            prepared
        };
        let frame = detach(owner, start);
        self.0 = InputStorage::Borrowed(&[]);
        Ok(Some((frame, prepared)))
    }

    fn backing_within(&mut self, limit: usize) -> Option<(&mut FrameBuffer, usize)> {
        match &mut self.0 {
            InputStorage::Transferable { owner, skip } if owner.retained_bytes() <= limit => {
                let start = owner.start + *skip;
                Some((owner, start))
            }
            _ => None,
        }
    }

    fn compact_backing(&mut self, limit: usize) -> Option<(&mut FrameBuffer, usize)> {
        self.backing_within(limit)
            .filter(|(owner, _)| owner.retained_bytes() == owner.buffer.len())
    }

    /// Retain a selected range with a new prefix. Move bounded backing if
    /// there is room before the range; otherwise copy just the new frame.
    ///
    /// # Errors
    ///
    /// Range, size and allocation errors leave the input unchanged.
    pub fn try_retain_range_with_prefix(
        &mut self,
        range: Range<usize>,
        prefix: &[u8],
        capacity_limit: usize,
    ) -> Result<OwnedFrame, Error> {
        self.reframe_with(range, prefix, capacity_limit, || Ok(()))
            .map(|(frame, ())| frame)
    }

    pub(in crate::official) fn reframe_with<T>(
        &mut self,
        range: Range<usize>,
        prefix: &[u8],
        capacity_limit: usize,
        prepare: impl FnOnce() -> Result<T, Error>,
    ) -> Result<(OwnedFrame, T), Error> {
        let selected = self.bytes().get(range.clone()).ok_or(Error::Truncated)?;
        let len = prefix
            .len()
            .checked_add(selected.len())
            .ok_or(Error::Overflow)?;
        if len > capacity_limit {
            return Err(Error::Capacity);
        }
        if let Some((owner, base)) = self.backing_within(capacity_limit)
            && let Some(start) = (base + range.start).checked_sub(prefix.len())
        {
            let end = base + range.end;
            let prepared = prepare()?;
            owner.buffer[..start].zeroize();
            owner.buffer[start..base + range.start].copy_from_slice(prefix);
            owner.buffer[end..].zeroize();
            owner.buffer.truncate(end);
            let frame = detach(owner, start);
            self.0 = InputStorage::Borrowed(&[]);
            return Ok((frame.freeze(), prepared));
        }
        let frame = OwnedFrame::copy_from_parts(prefix, &self.bytes()[range])?;
        if frame.retained_bytes() > capacity_limit {
            return Err(Error::Capacity);
        }
        let prepared = prepare()?;
        Ok((frame, prepared))
    }
}

fn detach(owner: &mut FrameBuffer, start: usize) -> FrameBuffer {
    let mut frame = mem::take(owner);
    frame.start = start;
    frame
}

impl<'a> From<&'a [u8]> for FrameInput<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self(InputStorage::Borrowed(bytes))
    }
}

impl fmt::Debug for FrameInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameInput")
            .field("len", &self.bytes().len())
            .finish_non_exhaustive()
    }
}

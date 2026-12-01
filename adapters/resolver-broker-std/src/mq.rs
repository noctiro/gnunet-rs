//! Remote request credits and the physical send order of their frames.

use gnunet_client::resolver_handle::{Outbound, RequestId};
use gnunet_types::Error;
use std::{collections::VecDeque, io};

pub(crate) enum Admission {
    External,
    Inline,
}

struct Credit {
    request: RequestId,
    frame: Vec<u8>,
    // Present only while the original encoded bytes are in the send order.
    written: Option<usize>,
}

pub(crate) enum Write {
    Empty,
    Partial,
    Complete,
    Closed,
    Io(io::Error),
}

pub(crate) struct Mq {
    max_frames: usize,
    credits: Vec<Credit>,
    queue: VecDeque<RequestId>,
}

impl Mq {
    pub(crate) fn new(max_frames: usize) -> Result<Self, Error> {
        let mut credits = Vec::new();
        credits
            .try_reserve_exact(max_frames)
            .map_err(|_| Error::Capacity)?;
        let mut queue = VecDeque::new();
        queue
            .try_reserve_exact(max_frames)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            max_frames,
            credits,
            queue,
        })
    }

    pub(crate) fn queued(&self) -> usize {
        self.queue.len()
    }

    pub(crate) fn admit(
        &mut self,
        size: usize,
        class: Admission,
        admit: impl FnOnce() -> Result<RequestId, Error>,
    ) -> Result<RequestId, Error> {
        let limit = match class {
            Admission::External => self.max_frames - 1,
            Admission::Inline => self.max_frames,
        };
        if self.credits.len() >= limit {
            return Err(Error::Capacity);
        }
        let mut frame = Vec::new();
        frame.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        frame.resize(size, 0);
        let request = admit()?;
        self.credits.push(Credit {
            request,
            frame,
            written: None,
        });
        Ok(request)
    }

    fn credit(&mut self, request: RequestId) -> Result<&mut Credit, Error> {
        self.credits
            .iter_mut()
            .find(|credit| credit.request == request)
            .ok_or(Error::Stale)
    }

    pub(crate) fn output(&mut self, request: RequestId) -> Result<&mut [u8], Error> {
        let credit = self.credit(request)?;
        if credit.written.is_some() {
            return Err(Error::Stale);
        }
        Ok(&mut credit.frame)
    }

    pub(crate) fn submit(&mut self, frame: Outbound) -> Result<(), Error> {
        let credit = self.credit(frame.request)?;
        if credit.written.is_some() || credit.frame.len() != frame.len {
            return Err(Error::Stale);
        }
        credit.written = Some(0);
        self.queue.push_back(frame.request);
        Ok(())
    }

    pub(crate) fn reconcile(&mut self, mut live: impl FnMut(RequestId) -> bool) {
        self.credits
            .retain(|credit| credit.written.is_some() || live(credit.request));
    }

    pub(crate) fn clear(&mut self) {
        self.queue.clear();
        for credit in &mut self.credits {
            credit.written = None;
        }
    }

    /// Borrow the original queued bytes for one nonblocking write. Pending
    /// frames still own their credit even if the core request is gone.
    pub(crate) fn write(
        &mut self,
        chunk_bytes: usize,
        write: impl FnOnce(&[u8]) -> io::Result<usize>,
    ) -> Result<Write, Error> {
        let Some(request) = self.queue.front().copied() else {
            return Ok(Write::Empty);
        };
        let credit = self.credit(request)?;
        let at = credit.written.ok_or(Error::Stale)?;
        let size = credit.frame.len();
        let end = at.saturating_add(chunk_bytes).min(size);
        let bytes = credit
            .frame
            .get(at..end)
            .filter(|bytes| !bytes.is_empty())
            .ok_or(Error::Stale)?;
        let n = match write(bytes) {
            Ok(0) => return Ok(Write::Closed),
            Ok(n) if n <= bytes.len() => n,
            Ok(_) => return Err(Error::Stale),
            Err(error) => return Ok(Write::Io(error)),
        };
        let at = at + n;
        if at < size {
            credit.written = Some(at);
            Ok(Write::Partial)
        } else {
            credit.written = None;
            self.queue.pop_front();
            Ok(Write::Complete)
        }
    }
}

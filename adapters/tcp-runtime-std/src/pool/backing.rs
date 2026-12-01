//! Give session storage to active owners; keep one cleared set for reuse.
use gnunet_tcp_communicator_core::session::Buffers;
use gnunet_types::Error;
use std::num::NonZeroUsize;

pub(super) struct Backing<'a> {
    completions: NonZeroUsize,
    spare: Option<Buffers<'a>>,
}

impl<'a> Backing<'a> {
    pub(super) fn new(completions: usize, callback_capacity: usize) -> Result<Self, Error> {
        let completions = NonZeroUsize::new(completions)
            .filter(|count| count.get() <= callback_capacity)
            .ok_or(Error::InvalidInput)?;
        Ok(Self {
            completions,
            spare: None,
        })
    }

    pub(super) fn acquire(&mut self) -> Result<Buffers<'a>, Error> {
        self.spare
            .take()
            .map_or_else(|| Buffers::allocate(self.completions), Ok)
    }

    pub(super) fn recycle(&mut self, buffers: Buffers<'a>) {
        if self.spare.is_none() {
            self.spare = Some(buffers);
        }
    }
}

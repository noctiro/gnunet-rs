//! Reusable sensitive storage for synchronous message operations.

use super::reserve;
use crate::{Error, SensitiveBuffer};
use gnunet_types::Error as Fault;

type Buffers<const N: usize> = [SensitiveBuffer<N>; 1];

pub(crate) struct MessageWorkspace<const N: usize>(Box<Buffers<N>>);

impl<const N: usize> MessageWorkspace<N> {
    pub(super) fn new() -> Result<Self, Error> {
        let mut buffers = reserve(1)?;
        buffers.push(SensitiveBuffer::new());
        let boxed = buffers
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Fault::Conflict)?;
        Ok(Self(boxed))
    }

    pub(super) const fn retained_bytes() -> usize {
        size_of::<Buffers<N>>()
    }

    pub(crate) fn scratch(&mut self) -> &mut SensitiveBuffer<N> {
        let [scratch] = self.0.as_mut();
        scratch
    }

    pub(crate) fn with_cleared_scratch<T>(
        &mut self,
        compose: impl FnOnce(&mut SensitiveBuffer<N>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let scratch = ClearOnDrop(self.scratch());
        compose(scratch.0)
    }
}

struct ClearOnDrop<'a, const N: usize>(&'a mut SensitiveBuffer<N>);

impl<const N: usize> Drop for ClearOnDrop<'_, N> {
    fn drop(&mut self) {
        self.0.clear();
    }
}

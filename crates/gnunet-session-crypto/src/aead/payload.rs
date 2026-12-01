//! Borrowed payload transfer and erased backend keystream batches.

use cipher::{
    Block, BlockSizeUser, InOutBuf, ParBlocks, StreamCipherBackend, StreamCipherClosure,
    StreamCipherCore, array::ArraySize,
};
use core::{fmt, marker::PhantomData};
use gnunet_types::Error;
use zeroize::Zeroizing;

/// An AEAD payload and its exact destination, either in place or disjoint.
pub struct Payload<'input, 'output>(Storage<'input, 'output>);

enum Storage<'input, 'output> {
    InPlace(&'output mut [u8]),
    Separate(InOutBuf<'input, 'output, u8>),
}

impl<'input, 'output> Payload<'input, 'output> {
    /// Read and write the same caller storage.
    #[must_use]
    pub const fn in_place(bytes: &'output mut [u8]) -> Self {
        Self(Storage::InPlace(bytes))
    }

    /// Transform immutable input directly into an equally sized destination.
    ///
    /// # Errors
    /// Returns `Capacity` for unequal lengths without changing the destination.
    pub fn separate(input: &'input [u8], output: &'output mut [u8]) -> Result<Self, Error> {
        let buffer = InOutBuf::new(input, output).map_err(|_| Error::Capacity)?;
        Ok(Self(Storage::Separate(buffer)))
    }

    pub(crate) fn input(&self) -> &[u8] {
        match &self.0 {
            Storage::InPlace(bytes) => bytes,
            Storage::Separate(buffer) => buffer.get_in(),
        }
    }

    pub(crate) fn into_output(self) -> &'output mut [u8] {
        match self.0 {
            Storage::InPlace(bytes) => bytes,
            Storage::Separate(buffer) => buffer.into_out(),
        }
    }

    // The AEAD has already validated the full counter range. Consume the core
    // so the final mask, even if partially used, cannot be reused.
    pub(crate) fn apply<C: StreamCipherCore>(&mut self, mut core: C) {
        let bytes = match &mut self.0 {
            Storage::InPlace(bytes) => (&mut **bytes).into(),
            Storage::Separate(buffer) => buffer.reborrow(),
        };
        if bytes.is_empty() {
            return;
        }
        core.process_with_backend(Apply::<C::BlockSize> {
            bytes,
            block_size: PhantomData,
        });
    }
}

impl fmt::Debug for Payload<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payload")
            .field("len", &self.input().len())
            .finish_non_exhaustive()
    }
}

struct Apply<'input, 'output, Size> {
    bytes: InOutBuf<'input, 'output, u8>,
    block_size: PhantomData<Size>,
}

impl<Size: ArraySize> BlockSizeUser for Apply<'_, '_, Size> {
    type BlockSize = Size;
}

impl<Size: ArraySize> StreamCipherClosure for Apply<'_, '_, Size> {
    #[inline(always)]
    fn call<B: StreamCipherBackend<BlockSize = Size>>(self, backend: &mut B) {
        let (blocks, mut tail) = self.bytes.into_chunks::<Size>();
        let (batches, blocks) = blocks.into_chunks::<B::ParBlocksSize>();
        if !batches.is_empty() {
            let mut mask = Zeroizing::new(ParBlocks::<B>::default());
            for mut batch in batches {
                backend.gen_par_ks_blocks(&mut mask);
                batch.xor_in2out(&mask);
            }
        }
        if !blocks.is_empty() || !tail.is_empty() {
            let mut mask = Zeroizing::new(Block::<B>::default());
            for mut block in blocks {
                backend.gen_ks_block(&mut mask);
                block.xor_in2out(&mask);
            }
            if !tail.is_empty() {
                backend.gen_ks_block(&mut mask);
                let len = tail.len();
                tail.xor_in2out(&mask[..len]);
            }
        }
    }
}

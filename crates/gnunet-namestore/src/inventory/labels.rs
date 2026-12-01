//! Bounded NFC scratch for a synchronous authority operation.

use super::{Limits, grow};
use crate::{MAX_LABEL_BYTES, policy::LabelInput};
use alloc::vec::Vec;
use gnunet_types::Error;
use zeroize::Zeroizing;

pub(super) struct LabelScratch {
    scalars: Zeroizing<Vec<u32>>,
    normalized: Zeroizing<Vec<u32>>,
    ordering: Zeroizing<Vec<u32>>,
    output: Zeroizing<[u8; MAX_LABEL_BYTES]>,
}

impl LabelScratch {
    pub(super) fn new() -> Self {
        Self {
            scalars: Zeroizing::new(Vec::new()),
            normalized: Zeroizing::new(Vec::new()),
            ordering: Zeroizing::new(Vec::new()),
            output: Zeroizing::new([0; MAX_LABEL_BYTES]),
        }
    }

    pub(super) fn normalize<'a>(
        &'a mut self,
        bytes: &'a [u8],
        limits: Limits,
    ) -> Result<&'a [u8], Error> {
        if bytes.len() > limits.label_input_bytes {
            return Err(Error::TooLarge);
        }
        let input = LabelInput::check(bytes, limits.label_bytes)?;
        if let Some(canonical) = input.canonical_ascii() {
            return Ok(canonical);
        }
        let expanded = bytes.len().checked_mul(4).ok_or(Error::Overflow)?;
        grow(&mut self.scalars, bytes.len(), 0)?;
        grow(&mut self.normalized, expanded, 0)?;
        grow(&mut self.ordering, expanded, 0)?;
        let n = input.write(
            &mut self.output[..limits.label_bytes],
            &mut self.scalars[..bytes.len()],
            &mut self.normalized[..expanded],
            &mut self.ordering[..expanded],
        )?;
        Ok(&self.output[..n])
    }
}

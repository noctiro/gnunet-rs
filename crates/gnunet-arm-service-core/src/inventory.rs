//! Immutable registry validation before native resources are attached.

use super::{Error, ServiceSpec};
use gnunet_arm_core::wire::{ArmAbi, INFO_BYTES};

/// Validated service definitions and the ABI used to encode their LIST response.
#[derive(Clone, Copy, Debug)]
pub struct ServiceInventory<'spec> {
    pub(super) specs: &'spec [ServiceSpec<'spec>],
    pub(super) abi: ArmAbi,
    maximum_list_bytes: usize,
}

impl<'spec> ServiceInventory<'spec> {
    /// Validate names and frame size while preserving the host's supplied order.
    pub fn new(specs: &'spec [ServiceSpec<'spec>], abi: ArmAbi) -> Result<Self, Error> {
        let mut total = abi.list_bytes();
        for (i, spec) in specs.iter().enumerate() {
            if spec.name.contains(&0)
                || spec.binary.contains(&0)
                || spec.name.eq_ignore_ascii_case(b"arm")
                || specs[..i]
                    .iter()
                    .any(|old| old.name.eq_ignore_ascii_case(spec.name))
            {
                return Err(Error::Malformed);
            }
            total = total
                .checked_add(INFO_BYTES)
                .and_then(|v| v.checked_add(spec.name.len()))
                .and_then(|v| v.checked_add(spec.binary.len()))
                .and_then(|v| v.checked_add(2))
                .ok_or(Error::Capacity)?;
        }
        if total > usize::from(u16::MAX) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            specs,
            abi,
            maximum_list_bytes: total,
        })
    }

    /// Complete LIST frame width when every configured service is registered.
    #[must_use]
    pub const fn maximum_list_bytes(&self) -> usize {
        self.maximum_list_bytes
    }
}

//! Explicit persistent FWPM metadata provisioning under the caller's identity.
pub(super) mod provision;
use super::NativeFailure;

fn check(operation: &'static str, code: u32) -> Result<(), NativeFailure> {
    if code == 0 {
        Ok(())
    } else {
        Err(NativeFailure { operation, code })
    }
}

//! Sole foreign descriptor transfer, before any descriptor can be reused.
use super::Inherited;
use crate::Failure;
use gnunet_service_startup::{InheritedMode, InheritedResources, TunHint, capture_with_tun};
#[expect(
    unsafe_code,
    reason = "The initial single-threaded process transfers one explicitly parent-owned FD and the shared startup descriptors exactly once"
)]
pub(crate) fn capture() -> Result<Inherited, Failure> {
    // SAFETY: this function is the first operation in main; hints designate
    // exclusively parent-transferred descriptors.
    let (captured, tun) =
        unsafe { capture_with_tun(InheritedMode::CloseAfterConfiguredBind, TunHint::Exit)? };
    match captured.inherited {
        InheritedResources::CloseAfterBind(hold) => {
            let nonempty = !hold.is_empty();
            let report = hold.abort();
            if nonempty {
                return Err(format!("EXIT has no IPC listener: refused inherited listener/readiness descriptors: {report:?}").into());
            }
        }
        InheritedResources::Listeners(_) => {
            return Err("unexpected EXIT startup ownership mode".into());
        }
    }
    Ok(Inherited {
        tun,
        parent: captured.parent_control,
        notice: captured.control_notice,
    })
}

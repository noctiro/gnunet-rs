//! Sole foreign descriptor transfer, before any descriptor can be reused.
use crate::Failure;
use gnunet_service_runtime::Activation;
use gnunet_service_startup::{
    InheritedMode, InheritedResources, ParentControl, TunHint, capture_with_tun,
};
use std::os::fd::OwnedFd;
pub(super) struct Inherited {
    pub tun: Option<OwnedFd>,
    pub activation: Activation,
    pub parent: Option<ParentControl>,
    pub notice: Option<gnunet_service_startup::ControlNotice>,
}
#[expect(
    unsafe_code,
    reason = "The initial single-threaded process transfers one explicitly parent-owned FD and the shared startup descriptors exactly once"
)]
pub(super) fn capture() -> Result<Inherited, Failure> {
    // SAFETY: this function is the first operation in main; hints designate
    // exclusively parent-transferred descriptors.
    let (captured, tun) = unsafe { capture_with_tun(InheritedMode::AdoptListeners, TunHint::Vpn)? };
    let activation = match captured.inherited {
        InheritedResources::Listeners(activation) => activation,
        InheritedResources::CloseAfterBind(_) => {
            return Err("wrong VPN startup descriptor route".into());
        }
    };
    Ok(Inherited {
        tun,
        activation,
        parent: captured.parent_control,
        notice: captured.control_notice,
    })
}

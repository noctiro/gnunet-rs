//! Native service process startup separated from protocol and application state.
//! Unix captures foreign descriptors before competing owners; Windows captures
//! only locations and opens fresh native resources. Process identity mechanisms
//! remain explicit and outside the shared async service host.
#![deny(unsafe_code, missing_docs)]
mod client;
mod ready_status;
pub use client::{ClientError, ClientStartup};
pub use gnunet_service_runtime::account::{configured_user, configured_user_with};
pub use ready_status::ReadyStatus;
#[cfg(any(unix, windows))]
mod stop;
#[cfg(any(unix, windows))]
pub use stop::{StopError, StopSignals, StopSubscription};
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
pub use gnunet_service_runtime::account::Identity;
#[cfg(windows)]
pub use gnunet_service_runtime::account::{
    IdentityError, IdentityMismatch, verify_configured_identity,
};
#[cfg(unix)]
pub use unix::CapturedStartup;
#[cfg(unix)]
pub use unix::ControlNotice;
#[cfg(unix)]
pub use unix::ControlReceiver;
#[cfg(unix)]
pub use unix::GroupsProfile;
#[cfg(unix)]
pub use unix::InheritedMode;
#[cfg(unix)]
pub use unix::InheritedResources;
#[cfg(unix)]
pub use unix::ParentControl;
#[cfg(unix)]
pub use unix::PrivilegeError;
#[cfg(unix)]
pub use unix::PrivilegePlan;
#[cfg(unix)]
pub use unix::PrivilegeReport;
#[cfg(unix)]
pub use unix::PrivilegeRoute;
#[cfg(unix)]
pub use unix::PrivilegeStage;
#[cfg(unix)]
pub use unix::ReadyWriter;
#[cfg(unix)]
pub use unix::RebindHold;
#[cfg(unix)]
pub use unix::ReleasePhase;
#[cfg(unix)]
pub use unix::ReleaseReport;
#[cfg(unix)]
pub use unix::TunHint;
#[cfg(unix)]
pub use unix::apply_privileges;
#[cfg(unix)]
pub use unix::capture_from_environment;
#[cfg(unix)]
pub use unix::capture_with_tun;
#[cfg(unix)]
pub use unix::daemon;
#[cfg(unix)]
pub use unix::resolve_user;
#[cfg(windows)]
pub use windows::{
    CapturedStartup, ConnectedParent, ControlReceiver, ParentControl, ParentRole, ReadyFailure,
    ReadySubmission, ReadyWriter, capture_from_environment, daemon,
};
#[cfg(all(windows, feature = "supervisor"))]
pub use windows::{
    ControlError, ControlSender, ParentBootstrap, ParentFailure, ReadyReceipt, launch,
};

//! Windows process startup policy over native resources and shared status bytes.
mod capture;
mod control;
/// Explicit native detached re-exec with original-child readiness ownership.
pub mod daemon;
mod grant;
/// Explicit supervised process creation and original-child bootstrap ownership.
#[cfg(feature = "supervisor")]
pub mod launch;
#[cfg(feature = "supervisor")]
mod parent;
mod ready;
pub use capture::CapturedStartup;
pub use capture::ConnectedParent;
pub use capture::ParentControl;
pub use capture::ParentRole;
pub use capture::capture_from_environment;
pub use control::ControlReceiver;
#[cfg(feature = "supervisor")]
pub use parent::{ControlError, ControlSender, ParentBootstrap, ParentFailure, ReadyReceipt};
pub use ready::ReadyFailure;
pub use ready::ReadySubmission;
pub use ready::ReadyWriter;

//! Windows service launch, readiness and recoverable detached re-exec.
#![cfg(windows)]

mod reexec;
pub use gnunet_service_runtime::{Activation, process};
pub use gnunet_service_startup::{
    ControlError, ControlSender, ParentBootstrap, ParentFailure, ParentRole, ReadyReceipt, daemon,
    launch,
};
pub use reexec::{DetachCause, DetachFailure, detach};

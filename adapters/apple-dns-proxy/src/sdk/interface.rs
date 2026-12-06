//! Bind upstream Network parameters to the interface retained for an Apple flow.
use super::NEAppProxyFlow;
use objc2::{msg_send, rc::Retained, runtime::AnyObject};
use std::ffi::{CStr, c_char, c_void};

#[link(name = "Network", kind = "framework")]
unsafe extern "C" {
    fn nw_interface_get_index(interface: *mut c_void) -> u32;
    fn nw_interface_get_name(interface: *mut c_void) -> *const c_char;
    fn nw_parameters_require_interface(parameters: *mut c_void, interface: *mut c_void);
}

#[derive(Clone)]
pub(crate) struct Interface(Retained<AnyObject>);
// SAFETY: Network/interface.h defines nw_interface_t as a static snapshot.
// This owner transfers retained snapshots from SDK callbacks without changing
// the interface object or using its associated flow on another thread.
unsafe impl Send for Interface {}

impl Interface {
    /// Adopt one +1 Objective-C nw_interface_t supplied by the Apple SDK.
    pub(crate) unsafe fn from_owned(raw: *mut AnyObject) -> Option<Self> {
        // SAFETY: The caller transfers this live interface reference, or null.
        unsafe { Retained::from_raw(raw) }.map(Self)
    }

    pub(crate) fn of(flow: &NEAppProxyFlow) -> Option<Self> {
        // SAFETY: Flow admission checked the selector; retain its +0 nw_interface_t.
        let object: Option<Retained<AnyObject>> = unsafe { msg_send![flow, networkInterface] };
        object.map(Self)
    }

    pub(crate) fn raw(&self) -> *mut c_void {
        Retained::as_ptr(&self.0).cast_mut().cast()
    }

    pub(crate) fn index(&self) -> u32 {
        // SAFETY: This retained object came from the SDK networkInterface property.
        unsafe { nw_interface_get_index(self.raw()) }
    }

    pub(crate) fn same_interface(&self, other: &Self) -> bool {
        self.raw() == other.raw() || (self.index() == other.index() && self.name() == other.name())
    }

    fn name(&self) -> &CStr {
        // SAFETY: The live retained interface owns the SDK's NUL-terminated name.
        unsafe { CStr::from_ptr(nw_interface_get_name(self.raw())) }
    }

    /// A retained Network interface describes a snapshot, not a live link.
    pub(crate) fn is_current(&self) -> bool {
        let index = self.index();
        // SAFETY: This live SDK interface lends a NUL-terminated interface name.
        index != 0 && unsafe { libc::if_nametoindex(self.name().as_ptr()) } == index
    }
}

/// The caller lends live, unsubmitted nw_parameters_t for exclusive configuration.
pub(crate) unsafe fn configure_upstream(
    flow: &NEAppProxyFlow,
    interface: Option<&Interface>,
    parameters: *mut c_void,
) {
    #[cfg(target_os = "macos")]
    // SAFETY: The flow accepts metadata on these exclusive parameters. The
    // selector takes an Objective-C object, not a void pointer.
    let _: () = unsafe { msg_send![flow, setMetadata: &*parameters.cast::<AnyObject>()] };
    #[cfg(not(target_os = "macos"))]
    let _ = flow;
    if let Some(interface) = interface {
        // SAFETY: The parameters retain this original SDK interface object.
        unsafe { nw_parameters_require_interface(parameters, interface.raw()) };
    }
}

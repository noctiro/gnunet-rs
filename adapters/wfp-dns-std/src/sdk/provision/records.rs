//! Verify provider and callout records while the FWPM allocation owns their fields.

use super::{
    BINDING_BYTES, Connection, Error, InstallationReceipt, Object, Problem, binding, role,
};
use crate::{
    contract::{Callout, DRIVER_PROVIDER, same_guid},
    sdk::check,
};
use std::{
    ffi::c_void,
    ptr::{self, NonNull},
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform as api;

impl Connection {
    #[expect(
        unsafe_code,
        reason = "queries the FWPM SDK and checks its owned provider record"
    )]
    pub(super) fn provider(&self, receipt: InstallationReceipt) -> Result<(), Error> {
        const OPERATION: &str = "FwpmProviderGetByKey0";
        let mut output = ptr::null_mut();
        // SAFETY: the live engine, fixed key and output are valid for this call.
        check(OPERATION, unsafe {
            api::FwpmProviderGetByKey0(self.raw(), &DRIVER_PROVIDER, &mut output)
        })?;
        let allocation = Allocation(NonNull::new(output).ok_or(Error::MissingOutput(OPERATION))?);
        let view = allocation.as_ref();
        let problem = if !same_guid(view.providerKey, DRIVER_PROVIDER) {
            Some(Problem::Identity)
        } else if view.flags != api::FWPM_PROVIDER_FLAG_PERSISTENT {
            Some(Problem::Flags)
        } else if !view.serviceName.is_null() {
            Some(Problem::Service)
        } else {
            // SAFETY: providerData is a nested blob of this live SDK allocation.
            let bound = unsafe { matches_blob(&view.providerData, &binding(receipt, 0)) };
            (!bound).then_some(Problem::Binding)
        };
        problem.map_or(Ok(()), |problem| {
            Err(Error::Shape {
                object: Object::Provider,
                problem,
            })
        })
    }

    #[expect(
        unsafe_code,
        reason = "queries the FWPM SDK and checks its owned callout record"
    )]
    pub(super) fn callout(
        &self,
        receipt: InstallationReceipt,
        callout: Callout,
    ) -> Result<u32, Error> {
        const OPERATION: &str = "FwpmCalloutGetByKey0";
        let key = callout.key();
        let mut output = ptr::null_mut();
        // SAFETY: the live engine, fixed key and output are valid for this call.
        check(OPERATION, unsafe {
            api::FwpmCalloutGetByKey0(self.raw(), &key, &mut output)
        })?;
        let allocation = Allocation(NonNull::new(output).ok_or(Error::MissingOutput(OPERATION))?);
        let view = allocation.as_ref();
        let problem = if !same_guid(view.calloutKey, key) {
            Some(Problem::Identity)
        } else if view.providerKey.is_null()
            // SAFETY: null is excluded and the GUID belongs to this live allocation.
            || !same_guid(unsafe { *view.providerKey }, DRIVER_PROVIDER)
        {
            Some(Problem::Provider)
        } else if !same_guid(view.applicableLayer, callout.layer()) {
            Some(Problem::Layer)
        } else if view.flags & !api::FWPM_CALLOUT_FLAG_REGISTERED
            != api::FWPM_CALLOUT_FLAG_PERSISTENT
        {
            Some(Problem::Flags)
        } else {
            // SAFETY: providerData is a nested blob of this live SDK allocation.
            let bound =
                unsafe { matches_blob(&view.providerData, &binding(receipt, role(callout))) };
            (!bound).then_some(Problem::Binding)
        };
        if let Some(problem) = problem {
            return Err(Error::Shape {
                object: Object::Callout(callout),
                problem,
            });
        }
        if view.calloutId == 0 {
            return Err(Error::MissingOutput(OPERATION));
        }
        Ok(view.calloutId)
    }
}

/// # Safety
/// If `blob.data` is non-null and the recorded size matches, the pointer must
/// refer to initialized bytes in one allocation that stay live and unmodified
/// through the comparison.
#[expect(
    unsafe_code,
    reason = "checks a blob borrowed from an owned FWPM record"
)]
unsafe fn matches_blob(blob: &api::FWP_BYTE_BLOB, expected: &[u8; BINDING_BYTES]) -> bool {
    if blob.size != BINDING_BYTES as u32 || blob.data.is_null() {
        return false;
    }
    // SAFETY: the extent and pointer were checked; the caller guarantees that
    // the bytes can be borrowed for this comparison.
    unsafe { std::slice::from_raw_parts(blob.data, BINDING_BYTES) == expected }
}

// Only a successful FWPM query can supply this owned pointer.
struct Allocation<T>(NonNull<T>);

impl<T> Allocation<T> {
    #[expect(
        unsafe_code,
        reason = "borrows the record for the lifetime of its FWPM allocation"
    )]
    fn as_ref(&self) -> &T {
        // SAFETY: a successful FWPM query initialized and transferred this record.
        unsafe { self.0.as_ref() }
    }
}

impl<T> Drop for Allocation<T> {
    #[expect(
        unsafe_code,
        reason = "releases the original allocation through the FWPM SDK"
    )]
    fn drop(&mut self) {
        let mut pointer = self.0.as_ptr().cast::<c_void>();
        // SAFETY: this unique allocation was transferred by FWPM and none of
        // its fields can be borrowed past this owner.
        unsafe { api::FwpmFreeMemory0(&mut pointer) };
    }
}

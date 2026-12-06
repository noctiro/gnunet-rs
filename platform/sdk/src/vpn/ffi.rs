//! Raw C memory, handle and descriptor transfers.

use super::{
    GnVpn, GnVpnCommand, GnVpnOptions, GnVpnToken,
    control::{channel, status},
};
use crate::{GnBytes, GnNode, GnNodeOptions, INVALID, OK, SETUP_ERROR, config::Options, worker};
use gnunet_service_runtime::network::SocketPolicy;
use std::{mem::MaybeUninit, ptr, time::Duration};

const DIAGNOSTIC_BYTES: usize = 4096;

/// Copy options and start a worker with an application-owned VPN provider.
///
/// # Safety
/// All inputs and their ranges are readable. Both output slots are distinct
/// writable locations. The caller keeps the two original owners live until
/// their accesses and native callbacks have retired.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_node_start_with_vpn(
    options: *const GnNodeOptions,
    vpn_options: *const GnVpnOptions,
    out: *mut *mut GnNode,
    vpn_out: *mut *mut GnVpn,
) -> i32 {
    // SAFETY: input and output requirements are the shared startup contract.
    unsafe { start(options, vpn_options, SocketPolicy::default(), out, vpn_out) }
}

/// # Safety
/// Non-null, distinct output slots must be writable.
pub(super) unsafe fn clear_outputs(out: *mut *mut GnNode, vpn_out: *mut *mut GnVpn) -> bool {
    if out.is_null() || vpn_out.is_null() || out.cast::<()>() == vpn_out.cast::<()>() {
        return false;
    }
    // SAFETY: both output slots are independent and writable as specified.
    unsafe {
        out.write(ptr::null_mut());
        vpn_out.write(ptr::null_mut());
    }
    true
}

/// # Safety
/// The options and their byte ranges must be readable, and the output
/// slots must meet the contract of `clear_outputs`.
pub(super) unsafe fn start(
    options: *const GnNodeOptions,
    vpn_options: *const GnVpnOptions,
    socket_policy: SocketPolicy,
    out: *mut *mut GnNode,
    vpn_out: *mut *mut GnVpn,
) -> i32 {
    // SAFETY: caller supplies distinct writable outputs except for rejected nulls.
    if !unsafe { clear_outputs(out, vpn_out) } {
        return INVALID;
    }
    // SAFETY: the caller lends each readable options object through this call.
    let (Some(options), Some(vpn_options)) = (unsafe { (options.as_ref(), vpn_options.as_ref()) })
    else {
        return INVALID;
    };
    // SAFETY: the options owner also lends the stated readable byte ranges.
    let Some(options) = (unsafe { Options::read(options) }) else {
        return INVALID;
    };
    let (vpn, provider) = match channel(vpn_options) {
        Ok(channel) => channel,
        Err(error) => return status(Err(error)),
    };
    let Ok(node) = worker::Node::start(options.with_vpn(provider, socket_policy)) else {
        return SETUP_ERROR;
    };
    // SAFETY: the original output slots remain writable and disjoint here.
    unsafe {
        out.write(Box::into_raw(Box::new(GnNode(node))));
        vpn_out.write(Box::into_raw(Box::new(vpn)));
    }
    OK
}

/// Claim one complete command and copy its optional raw packet.
///
/// # Safety
/// The handle is live and the command and packet output areas are writable
/// and disjoint from each other and the handle, for the entire call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_next(
    vpn: *const GnVpn,
    timeout_ms: u32,
    command: *mut GnVpnCommand,
    packet: *mut u8,
    capacity: usize,
) -> i32 {
    // SAFETY: a non-null handle stays live for this shared call.
    let Some(vpn) = (unsafe { vpn.as_ref() }) else {
        return INVALID;
    };
    let packet_capacity = vpn.packet_capacity();
    if command.is_null() || capacity < packet_capacity || (packet_capacity != 0 && packet.is_null())
    {
        return INVALID;
    }
    // SAFETY: the caller lends the independent command output for the call.
    let command = unsafe { &mut *command.cast::<MaybeUninit<GnVpnCommand>>() };
    let packet = if packet_capacity == 0 {
        &mut []
    } else {
        // SAFETY: this non-null range is writable for the checked extent and
        // stays disjoint from the command, handle, and original source packet.
        unsafe { std::slice::from_raw_parts_mut(packet.cast::<MaybeUninit<u8>>(), packet_capacity) }
    };
    vpn.next(Duration::from_millis(timeout_ms.into()), command, packet)
}

/// Check whether the original token is still eligible for native submission.
/// This does not consume the claim or change its completion requirements.
///
/// # Safety
/// The original handle remains live through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_check_submission(vpn: *const GnVpn, token: GnVpnToken) -> i32 {
    // SAFETY: a non-null handle is kept live by its original owner.
    let Some(vpn) = (unsafe { vpn.as_ref() }) else {
        return INVALID;
    };
    vpn.check_submission(token)
}

/// Complete the exact original configuration request.
///
/// # Safety
/// Keep the handle live and lend the diagnostic range through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_route_complete(
    vpn: *const GnVpn,
    token: GnVpnToken,
    outcome: u32,
    detail: GnBytes,
) -> i32 {
    // SAFETY: both the handle and the UTF-8 range are live during the call.
    let (Some(vpn), Some(detail)) = (unsafe { (vpn.as_ref(), detail.text(DIAGNOSTIC_BYTES)) })
    else {
        return INVALID;
    };
    vpn.complete_route(token, outcome, detail)
}

/// Complete installation with a synchronously borrowed native raw IP descriptor.
///
/// # Safety
/// The handle is live. The caller retains its original validated descriptor
/// throughout this call. A negative value is invalid.
#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_install_descriptor(
    vpn: *const GnVpn,
    token: GnVpnToken,
    fd: i32,
) -> i32 {
    // SAFETY: the caller retains the original live handle.
    let Some(vpn) = (unsafe { vpn.as_ref() }) else {
        return INVALID;
    };
    if fd < 0 {
        return INVALID;
    }
    vpn.install_descriptor(token, || {
        // SAFETY: the provider guarantees the original descriptor stays live
        // for this synchronous call. The controller duplicates it.
        unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }
    })
}

/// Complete an actual packet write without replay.
///
/// # Safety
/// Keep the handle live and lend the diagnostic range through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_write_complete(
    vpn: *const GnVpn,
    token: GnVpnToken,
    outcome: u32,
    detail: GnBytes,
) -> i32 {
    // SAFETY: caller lends the handle and diagnostic for the duration.
    let (Some(vpn), Some(detail)) = (unsafe { (vpn.as_ref(), detail.text(DIAGNOSTIC_BYTES)) })
    else {
        return INVALID;
    };
    vpn.complete_write(token, outcome, detail)
}

/// Submit a whole input packet, copying only after provider admission.
///
/// # Safety
/// Keep the handle live and supply a readable extent for the original packet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_receive(
    vpn: *const GnVpn,
    packet: *const u8,
    size: usize,
) -> i32 {
    // SAFETY: the caller keeps the opaque handle live for this call.
    let Some(vpn) = (unsafe { vpn.as_ref() }) else {
        return INVALID;
    };
    if packet.is_null() || size == 0 || size > vpn.packet_capacity() {
        return INVALID;
    }
    // SAFETY: the caller lends this original packet's readable extent.
    vpn.receive(unsafe { std::slice::from_raw_parts(packet, size) })
}

/// Stop new packet I/O on this provider. Routing and claimed writes may still
/// complete using their original tokens while the node shuts down.
///
/// # Safety
/// Keep the handle live throughout this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_fence(vpn: *const GnVpn) -> i32 {
    // SAFETY: the caller keeps the opaque handle live for this call.
    let Some(vpn) = (unsafe { vpn.as_ref() }) else {
        return INVALID;
    };
    vpn.fence()
}

/// Fence the provider and report actual native teardown.
///
/// # Safety
/// Keep the handle live and lend any diagnostic range through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_revoke(vpn: *const GnVpn, absent: u32, detail: GnBytes) -> i32 {
    // SAFETY: both external borrows stay live through this call.
    let (Some(vpn), Some(detail)) = (unsafe { (vpn.as_ref(), detail.text(DIAGNOSTIC_BYTES)) })
    else {
        return INVALID;
    };
    vpn.revoke(absent, detail)
}

/// Release an original VPN control handle.
///
/// # Safety
/// Non-null handles must have been transferred by start exactly once. Exclude
/// every other access during destruction and retire native callbacks first.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_vpn_destroy(vpn: *mut GnVpn) {
    if !vpn.is_null() {
        // SAFETY: this is the original singly owned transferred allocation.
        drop(unsafe { Box::from_raw(vpn) });
    }
}

use crate::{GnNode, INVALID, OK};
use gnunet_node_host::Ready;
use std::{net::SocketAddr, ptr};

/// Current worker phase and metadata from its original readiness observation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct GnNodeSnapshot {
    pub(crate) phase: u32,
    pub(crate) has_ready: u32,
    pub(crate) peer: [u8; 32],
    pub(crate) unix_mtu: u16,
    pub(crate) listener_count: usize,
}

/// A bound IP endpoint copied through the C ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GnNodeListener {
    pub(crate) transport: u8,
    pub(crate) family: u8,
    pub(crate) port: u16,
    pub(crate) scope_id: u32,
    pub(crate) flow_info: u32,
    pub(crate) address: [u8; 16],
}

#[repr(u8)]
#[derive(Clone, Copy)]
pub(crate) enum Transport {
    Tcp = 1,
    Udp = 2,
    Quic = 3,
    Http3 = 4,
}

impl GnNodeListener {
    pub(crate) fn new(transport: Transport, address: SocketAddr) -> Self {
        let (family, octets, scope_id, flow_info) = match address {
            SocketAddr::V4(address) => {
                let mut octets = [0; 16];
                octets[..4].copy_from_slice(&address.ip().octets());
                (4, octets, 0, 0)
            }
            SocketAddr::V6(address) => (
                6,
                address.ip().octets(),
                address.scope_id(),
                address.flowinfo(),
            ),
        };
        Self {
            transport: transport as u8,
            family,
            port: address.port(),
            scope_id,
            flow_info,
            address: octets,
        }
    }
}

pub(crate) struct InitialReadiness {
    peer: [u8; 32],
    unix_mtu: u16,
    listeners: Box<[GnNodeListener]>,
}

impl From<&Ready> for InitialReadiness {
    fn from(ready: &Ready) -> Self {
        let groups = [
            (Transport::Tcp, &ready.tcp_addresses),
            (Transport::Udp, &ready.udp_addresses),
            (Transport::Quic, &ready.quic_addresses),
            (Transport::Http3, &ready.http3_addresses),
        ];
        let mut listeners = Vec::with_capacity(groups.iter().map(|(_, addrs)| addrs.len()).sum());
        for (transport, addresses) in groups {
            listeners.extend(
                addresses
                    .iter()
                    .map(|&address| GnNodeListener::new(transport, address)),
            );
        }
        Self {
            peer: ready.peer,
            unix_mtu: ready.unix_mtu.map_or(0, std::num::NonZeroU16::get),
            listeners: listeners.into_boxed_slice(),
        }
    }
}

/// Copy the current phase and metadata from the first readiness observation.
///
/// # Safety
/// Keep a non-null handle alive and supply a separate writable output slot.
#[expect(unsafe_code, reason = "Exported C ABI writes one initialized snapshot")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_node_snapshot(
    node: *const GnNode,
    out: *mut GnNodeSnapshot,
) -> i32 {
    // SAFETY: a non-null node is an owned live handle supplied by the caller.
    let Some(node) = (unsafe { node.as_ref() }) else {
        return INVALID;
    };
    if out.is_null() {
        return INVALID;
    }
    let snapshot = node.0.with_status(|phase, initial| {
        initial.map_or_else(
            || GnNodeSnapshot {
                phase,
                ..GnNodeSnapshot::default()
            },
            |initial| GnNodeSnapshot {
                phase,
                has_ready: 1,
                peer: initial.peer,
                unix_mtu: initial.unix_mtu,
                listener_count: initial.listeners.len(),
            },
        )
    });
    // SAFETY: the caller keeps the independent output slot writable.
    unsafe { out.write(snapshot) };
    OK
}

/// Copy the complete immutable inventory previously counted by a ready snapshot.
/// Insufficient capacity or missing readiness returns `INVALID` without a copy.
///
/// # Safety
/// Keep the node handle alive. Supply separate writable storage for `capacity`
/// listeners, or a null pointer for an empty inventory with zero capacity.
#[expect(unsafe_code, reason = "Exported C ABI copies into caller storage")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn gnunet_node_listeners(
    node: *const GnNode,
    out: *mut GnNodeListener,
    capacity: usize,
) -> i32 {
    // SAFETY: a non-null node is an owned live handle supplied by the caller.
    let Some(node) = (unsafe { node.as_ref() }) else {
        return INVALID;
    };
    node.0.with_status(|_, initial| {
        let Some(initial) = initial else {
            return INVALID;
        };
        let listeners = &initial.listeners;
        if capacity < listeners.len() || (out.is_null() && capacity != 0) {
            return INVALID;
        }
        if !listeners.is_empty() {
            // SAFETY: capacity covers the inventory and the caller supplies distinct storage.
            unsafe { ptr::copy_nonoverlapping(listeners.as_ptr(), out, listeners.len()) };
        }
        OK
    })
}

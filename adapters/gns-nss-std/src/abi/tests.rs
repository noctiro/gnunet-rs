use super::*;
use std::{ffi::CStr, mem::MaybeUninit, net::Ipv6Addr};

#[test]
fn forward_preflight_does_not_publish_a_partial_result() {
    let mut result = hostent {
        h_name: ptr::null_mut(),
        h_aliases: ptr::null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: ptr::null_mut(),
    };
    let mut buffer = [0xa5_u8];
    let mut errno = 0;
    let mut herr = 0;
    // SAFETY: the name is terminated and all outputs are disjoint writable storage.
    let status = unsafe {
        _nss_gns6_gethostbyname_r(
            c"host.gnu".as_ptr(),
            &mut result,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut errno,
            &mut herr,
        )
    };
    assert_eq!((status, errno, herr), (TRYAGAIN, libc::ERANGE, NO_RECOVERY));
    assert_eq!(buffer, [0xa5]);
    assert!(result.h_name.is_null());
    assert!(result.h_addr_list.is_null());

    // SAFETY: the null status output is handled without reading other arguments.
    let status = unsafe {
        _nss_gns6_gethostbyname2_r(
            ptr::null(),
            libc::AF_INET,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut errno,
            ptr::null_mut(),
        )
    };
    assert_eq!((status, errno), (UNAVAIL, libc::ERANGE));
}

#[test]
fn ipv6_result_points_to_aligned_caller_storage() -> Result<(), c_int> {
    #[repr(align(16))]
    struct Storage([u8; 128]);

    let mut storage = Storage([0; 128]);
    let buffer = &mut storage.0[1..];
    let mut result = MaybeUninit::<hostent>::uninit();
    let mut call = RawLookup {
        name: c"host.gnu".as_ptr(),
        af: libc::AF_UNSPEC,
        result: result.as_mut_ptr(),
        buffer: buffer.as_mut_ptr().cast(),
        buflen: buffer.len(),
    };
    let address = Ipv6Addr::LOCALHOST;
    // SAFETY: the C string is terminated; the result and buffer are disjoint
    // writable locations, and their storage outlives the checked request.
    let request = unsafe { call.prepare(Profile::V6) }.map_err(|reply| reply.errno)?;
    let reply = request.publish(&[IpAddr::V6(address)]);
    assert_eq!((reply.code, reply.errno, reply.herr), (SUCCESS, 0, 0));
    // SAFETY: a successful publish initialized the result and its pointer tables.
    unsafe {
        let result = result.assume_init();
        assert_eq!(result.h_addrtype, libc::AF_INET6);
        assert_eq!(result.h_length, 16);
        assert_eq!(CStr::from_ptr(result.h_name), c"host.gnu");
        assert!(result.h_aliases.read().is_null());
        let stored = result.h_addr_list.read().cast::<[u8; 16]>();
        assert!(stored.cast::<libc::in6_addr>().is_aligned());
        assert_eq!(stored.read(), address.octets());
        assert!(result.h_addr_list.add(1).read().is_null());
    }
    Ok(())
}

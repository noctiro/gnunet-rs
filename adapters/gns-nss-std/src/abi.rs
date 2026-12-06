//! The actual GNU libc NSS host-address ABI; caller storage owns every pointer.
use crate::{Completion, Error, Family, Limits, Outcome};
use libc::{c_char, c_int, c_void, hostent, size_t, socklen_t};
use std::{
    mem::{align_of, size_of},
    net::IpAddr,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr::{self, NonNull},
};

#[cfg(test)]
mod tests;

const TRYAGAIN: c_int = -2;
const UNAVAIL: c_int = -1;
const NOTFOUND: c_int = 0;
const SUCCESS: c_int = 1;
const TRY_AGAIN: c_int = 2;
const NO_RECOVERY: c_int = 3;
const NO_DATA: c_int = 4;
#[derive(Clone, Copy)]
enum Profile {
    Both,
    V4,
    V6,
}
fn family(profile: Profile, af: c_int) -> Option<Family> {
    let af = if af == libc::AF_UNSPEC {
        if matches!(profile, Profile::V6) {
            libc::AF_INET6
        } else {
            libc::AF_INET
        }
    } else {
        af
    };
    match af {
        libc::AF_INET if !matches!(profile, Profile::V6) => Some(Family::V4),
        libc::AF_INET6 if !matches!(profile, Profile::V4) => Some(Family::V6),
        _ => None,
    }
}
struct Reply {
    code: c_int,
    errno: c_int,
    herr: c_int,
}
impl Reply {
    const INVALID: Self = Self::new(UNAVAIL, libc::EINVAL, NO_RECOVERY);
    const TOO_SMALL: Self = Self::new(TRYAGAIN, libc::ERANGE, NO_RECOVERY);

    const fn new(code: c_int, errno: c_int, herr: c_int) -> Self {
        Self { code, errno, herr }
    }
}
unsafe fn respond(
    errnop: *mut c_int,
    h_errnop: *mut c_int,
    operation: impl FnOnce() -> Reply,
) -> c_int {
    if errnop.is_null() || h_errnop.is_null() {
        return UNAVAIL;
    }
    let reply = catch_unwind(AssertUnwindSafe(operation)).unwrap_or(Reply::new(
        UNAVAIL,
        libc::EIO,
        NO_RECOVERY,
    ));
    // SAFETY: nonnull scalar outputs are writable and disjoint by the ABI contract.
    unsafe {
        ptr::write(errnop, reply.errno);
        ptr::write(h_errnop, reply.herr);
    }
    reply.code
}
fn errno(completion: &Completion) -> c_int {
    match completion.report.error.as_ref() {
        Some(Error::Busy | Error::Reentered) => libc::EAGAIN,
        Some(
            Error::Deadline
            | Error::Lookup(
                gnunet_gns_api_host::lookup::Cause::NativeDeadline
                | gnunet_gns_api_host::lookup::Cause::LogicalDeadline,
            ),
        ) => libc::ETIMEDOUT,
        Some(Error::Privileged) => libc::ENOENT,
        Some(Error::Protocol(gnunet_types::Error::Capacity)) => libc::ENOMEM,
        Some(
            Error::Protocol(gnunet_types::Error::InvalidInput | gnunet_types::Error::Malformed)
            | Error::Idna(_),
        ) => libc::EINVAL,
        Some(Error::Io(e)) => e.raw_os_error().unwrap_or(libc::EIO),
        Some(error) => {
            let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
            while let Some(e) = source {
                if let Some(io) = e.downcast_ref::<std::io::Error>() {
                    return io.raw_os_error().unwrap_or(libc::EIO);
                }
                source = e.source();
            }
            libc::EIO
        }
        None => libc::EIO,
    }
}
#[derive(Clone, Copy)]
struct Layout {
    alias: usize,
    name: usize,
    addresses: usize,
    pointers: usize,
}
fn aligned(base: usize, offset: usize, alignment: usize) -> Option<usize> {
    let absolute = base.checked_add(offset)?;
    let padding = (alignment - absolute % alignment) % alignment;
    offset.checked_add(padding)
}
fn layout(
    base: usize,
    available: usize,
    name: usize,
    count: usize,
    width: usize,
) -> Option<Layout> {
    let alias = aligned(base, 0, align_of::<*mut c_char>())?;
    let name_at = alias.checked_add(size_of::<*mut c_char>())?;
    // libc consumers can dereference each address as its native address
    // structure, independently of the address-list pointer table alignment.
    let addresses = aligned(
        base,
        name_at.checked_add(name)?.checked_add(1)?,
        align_of::<libc::in_addr>().max(align_of::<libc::in6_addr>()),
    )?;
    let pointers = aligned(
        base,
        addresses.checked_add(count.checked_mul(width)?)?,
        align_of::<*mut c_char>(),
    )?;
    let end = pointers.checked_add(
        count
            .checked_add(1)?
            .checked_mul(size_of::<*mut c_char>())?,
    )?;
    if available > isize::MAX as usize || end > available || base.checked_add(end).is_none() {
        None
    } else {
        Some(Layout {
            alias,
            name: name_at,
            addresses,
            pointers,
        })
    }
}
struct RawLookup {
    name: *const c_char,
    af: c_int,
    result: *mut hostent,
    buffer: *mut c_char,
    buflen: size_t,
}
impl RawLookup {
    // The export's safety contract governs all nonnull pointers and buffer length.
    unsafe fn prepare(&mut self, profile: Profile) -> Result<Request<'_>, Reply> {
        if self.name.is_null() {
            return Err(Reply::INVALID);
        }
        let result = NonNull::new(self.result).ok_or(Reply::INVALID)?;
        let family = family(profile, self.af).ok_or(Reply::INVALID)?;
        let limits = Limits::default();
        let mut length = 0;
        // SAFETY: the name is NUL terminated. Stop at the first NUL or the
        // configured bound without reading past the allocation.
        let name = unsafe {
            while length <= limits.name_bytes && self.name.add(length).read() != 0 {
                length += 1;
            }
            if length == 0 || length > limits.name_bytes {
                return Err(Reply::INVALID);
            }
            std::slice::from_raw_parts(self.name.cast::<u8>(), length)
        };
        let buffer = NonNull::new(self.buffer).ok_or(Reply::TOO_SMALL)?;
        layout(buffer.addr().get(), self.buflen, length, 0, 0).ok_or(Reply::TOO_SMALL)?;
        Ok(Request {
            name,
            family,
            limits,
            result,
            buffer,
            buflen: self.buflen,
        })
    }
}
struct Request<'call> {
    name: &'call [u8],
    family: Family,
    limits: Limits,
    result: NonNull<hostent>,
    buffer: NonNull<c_char>,
    buflen: size_t,
}
impl Request<'_> {
    fn resolve(self) -> Reply {
        let completion = crate::lookup(self.name, self.family, self.limits);
        if completion.report.failed() {
            let e = errno(&completion);
            let code = if matches!(completion.report.error, Some(Error::Busy)) {
                TRYAGAIN
            } else {
                UNAVAIL
            };
            let herr = if e == libc::EAGAIN {
                TRY_AGAIN
            } else {
                NO_RECOVERY
            };
            return Reply::new(code, e, herr);
        }
        match &completion.outcome {
            Outcome::Addresses(addresses) => self.publish(addresses),
            Outcome::NoData => Reply::new(NOTFOUND, 0, NO_DATA),
            Outcome::NotGns => Reply::new(UNAVAIL, libc::ENOENT, NO_RECOVERY),
            Outcome::Unavailable => Reply::new(UNAVAIL, errno(&completion), NO_RECOVERY),
        }
    }

    fn publish(self, addresses: &[IpAddr]) -> Reply {
        if addresses.is_empty()
            || addresses.iter().any(|address| {
                !matches!(
                    (self.family, address),
                    (Family::V4, IpAddr::V4(_)) | (Family::V6, IpAddr::V6(_))
                )
            })
        {
            return Reply::new(UNAVAIL, libc::EPROTO, NO_RECOVERY);
        }
        let (af, width) = match self.family {
            Family::V4 => (libc::AF_INET, size_of::<libc::in_addr>()),
            Family::V6 => (libc::AF_INET6, size_of::<libc::in6_addr>()),
        };
        let Some(positions) = layout(
            self.buffer.addr().get(),
            self.buflen,
            self.name.len(),
            addresses.len(),
            width,
        ) else {
            return Reply::TOO_SMALL;
        };
        let buffer = self.buffer.as_ptr();
        // SAFETY: preflight proves every range fits and aligns. The caller's
        // buffer is disjoint from name/result and each address has the selected width.
        unsafe {
            let aliases = buffer.add(positions.alias).cast::<*mut c_char>();
            aliases.write(ptr::null_mut());
            let name = buffer.add(positions.name);
            ptr::copy_nonoverlapping(self.name.as_ptr(), name.cast::<u8>(), self.name.len());
            name.add(self.name.len()).write(0);
            let pointers = buffer.add(positions.pointers).cast::<*mut c_char>();
            for (index, address) in addresses.iter().enumerate() {
                let address_at = buffer.add(positions.addresses + index * width);
                match address {
                    IpAddr::V4(v) => address_at
                        .cast::<[u8; size_of::<libc::in_addr>()]>()
                        .write(v.octets()),
                    IpAddr::V6(v) => address_at
                        .cast::<[u8; size_of::<libc::in6_addr>()]>()
                        .write(v.octets()),
                }
                pointers.add(index).write(address_at);
            }
            pointers.add(addresses.len()).write(ptr::null_mut());
            self.result.as_ptr().write(hostent {
                h_name: name,
                h_aliases: aliases,
                h_addrtype: af,
                h_length: width as c_int,
                h_addr_list: pointers,
            });
        }
        Reply::new(SUCCESS, 0, 0)
    }
}
unsafe fn boundary(
    profile: Profile,
    mut call: RawLookup,
    errnop: *mut c_int,
    h_errnop: *mut c_int,
) -> c_int {
    // SAFETY: the exported hook supplies writable outputs, a C string and a
    // buffer adhering to the documented ABI contract.
    unsafe {
        respond(errnop, h_errnop, || match call.prepare(profile) {
            Ok(request) => request.resolve(),
            Err(reply) => reply,
        })
    }
}
macro_rules! exports {
    ($name:ident, $name2:ident, $addr:ident, $profile:expr) => {
        /// GNU NSS forward host-address lookup with the profile's default family.
        ///
        /// # Safety
        /// If nonnull, name is a valid NUL-terminated C string; output pointers
        /// are aligned, writable and mutually disjoint. A nonnull buffer denotes
        /// buflen writable bytes disjoint from name and the other outputs. No
        /// pointer may be concurrently used.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name(
            name: *const c_char,
            result: *mut hostent,
            buffer: *mut c_char,
            buflen: size_t,
            errnop: *mut c_int,
            h_errnop: *mut c_int,
        ) -> c_int {
            // SAFETY: this hook forwards its complete unchanged GNU ABI contract.
            unsafe {
                boundary(
                    $profile,
                    RawLookup {
                        name,
                        af: libc::AF_UNSPEC,
                        result,
                        buffer,
                        buflen,
                    },
                    errnop,
                    h_errnop,
                )
            }
        }
        /// GNU NSS forward host-address lookup for an explicit native family.
        ///
        /// # Safety
        /// If nonnull, name is a valid NUL-terminated C string; output pointers
        /// are aligned, writable and mutually disjoint. A nonnull buffer denotes
        /// buflen writable bytes disjoint from name and the other outputs. No
        /// pointer may be concurrently used.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name2(
            name: *const c_char,
            af: c_int,
            result: *mut hostent,
            buffer: *mut c_char,
            buflen: size_t,
            errnop: *mut c_int,
            h_errnop: *mut c_int,
        ) -> c_int {
            // SAFETY: this hook forwards its complete unchanged GNU ABI contract.
            unsafe {
                boundary(
                    $profile,
                    RawLookup {
                        name,
                        af,
                        result,
                        buffer,
                        buflen,
                    },
                    errnop,
                    h_errnop,
                )
            }
        }
        /// GNU NSS reverse lookup, explicitly unavailable like the official module.
        ///
        /// # Safety
        /// If nonnull, errnop and h_errnop must be aligned, writable, disjoint
        /// integer outputs. Other arguments are not dereferenced or retained.
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $addr(
            _addr: *const c_void,
            _len: socklen_t,
            _af: c_int,
            _result: *mut hostent,
            _buffer: *mut c_char,
            _buflen: size_t,
            errnop: *mut c_int,
            h_errnop: *mut c_int,
        ) -> c_int {
            // SAFETY: the two scalar pointers are the only outputs touched.
            unsafe { respond(errnop, h_errnop, || Reply::INVALID) }
        }
    };
}
exports!(
    _nss_gns_gethostbyname_r,
    _nss_gns_gethostbyname2_r,
    _nss_gns_gethostbyaddr_r,
    Profile::Both
);
exports!(
    _nss_gns4_gethostbyname_r,
    _nss_gns4_gethostbyname2_r,
    _nss_gns4_gethostbyaddr_r,
    Profile::V4
);
exports!(
    _nss_gns6_gethostbyname_r,
    _nss_gns6_gethostbyname2_r,
    _nss_gns6_gethostbyaddr_r,
    Profile::V6
);

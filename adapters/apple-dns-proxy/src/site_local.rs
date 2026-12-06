//! Checked Apple DNS Proxy settings shared by configuration and the native provider.
use std::{io, str::FromStr};

/// Name of the deployment's default interface for unbound IPv6 site-local TCP.
///
/// The name is resolved when a flow needs it, so an interface can be attached
/// or replaced while the provider is running.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SiteLocalInterface([u8; libc::IFNAMSIZ]);

impl SiteLocalInterface {
    /// Lend the NUL-terminated name for synchronous SDK calls.
    #[cfg(feature = "provider")]
    pub(crate) const fn as_ptr(&self) -> *const std::ffi::c_char {
        self.0.as_ptr().cast()
    }
}

impl FromStr for SiteLocalInterface {
    type Err = io::Error;

    fn from_str(name: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Apple site-local interface name",
            )
        };
        if name.is_empty()
            || name.len() >= libc::IFNAMSIZ
            || name.bytes().all(|byte| byte.is_ascii_digit())
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(invalid());
        }
        let mut bytes = [0; libc::IFNAMSIZ];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(Self(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_requires_an_interface_name_not_a_zone_or_a_list() {
        assert_eq!(
            "utun4"
                .parse::<SiteLocalInterface>()
                .as_ref()
                .map(|name| std::ffi::CStr::from_bytes_until_nul(&name.0).ok())
                .map_err(io::Error::kind),
            Ok(Some(c"utun4"))
        );
        for invalid in [
            "",
            "4",
            "%en0",
            "en0 en1",
            "en0,en1",
            "en\0",
            "é",
            &"a".repeat(libc::IFNAMSIZ),
        ] {
            assert_eq!(
                invalid.parse::<SiteLocalInterface>().map_err(|e| e.kind()),
                Err(io::ErrorKind::InvalidInput)
            );
        }
    }
}

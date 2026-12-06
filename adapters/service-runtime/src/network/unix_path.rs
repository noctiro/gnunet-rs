//! Official pathname shortening against the native address layout.
use std::{
    borrow::Cow,
    io,
    path::{Path, PathBuf},
};
#[cfg(unix)]
use std::{
    ffi::OsString,
    os::unix::ffi::{OsStrExt, OsStringExt},
};

// Sixteen complete base32 digits consume exactly ten digest bytes.
const SUFFIX_BYTES: usize = 16;
const DIGEST_PREFIX_BYTES: usize = SUFFIX_BYTES * 5 / 8;

/// Apply `GNUNET_NETWORK_shorten_unixpath` to the expanded pathname.
///
/// Short paths retain the caller's ownership or borrow. Long paths drop whole
/// trailing components and append the first sixteen Crockford Base32 digits of
/// their SHA-512 digest. The delimiter remains `/` on all platforms.
///
/// # Errors
/// Rejects NUL, Windows non-Unicode names, or an oversized path with no fitting
/// prefix at a slash boundary.
pub fn shorten_unixpath(path: Cow<'_, Path>) -> io::Result<Cow<'_, Path>> {
    #[cfg(unix)]
    let original = path.as_os_str().as_bytes();
    #[cfg(windows)]
    let original = path.to_str().ok_or(io::ErrorKind::InvalidInput)?.as_bytes();
    if original.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let capacity = gnunet_native::network::unix_address_layout().path_bytes;
    if original.len() < capacity {
        return Ok(path);
    }
    let max_prefix = capacity - 1 - SUFFIX_BYTES;
    let slash = original[..=max_prefix]
        .iter()
        .rposition(|&byte| byte == b'/')
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot shorten Unix path while retaining its official uniqueness suffix",
            )
        })?;
    let digest = gnunet_hash::hash512(original);
    let mut suffix = [0; SUFFIX_BYTES];
    gnunet_types::base32::encode(&digest[..DIGEST_PREFIX_BYTES], &mut suffix)
        .map_err(io::Error::other)?;

    let mut bytes = Vec::with_capacity(slash + SUFFIX_BYTES);
    bytes.extend_from_slice(&original[..slash]);
    bytes.extend_from_slice(&suffix);
    #[cfg(unix)]
    let shortened = PathBuf::from(OsString::from_vec(bytes));
    #[cfg(windows)]
    let shortened = PathBuf::from(String::from_utf8(bytes).map_err(io::Error::other)?);
    Ok(Cow::Owned(shortened))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_path_preserves_ownership() -> io::Result<()> {
        let short = Path::new("run/gnunet.sock");
        let borrowed = shorten_unixpath(Cow::Borrowed(short))?;
        assert!(matches!(borrowed, Cow::Borrowed(p) if std::ptr::eq(p, short)));
        let owned = short.to_owned();
        let storage = owned.as_os_str().as_encoded_bytes().as_ptr();
        let shortened = shorten_unixpath(Cow::Owned(owned))?;
        assert!(matches!(shortened, Cow::Owned(p)
            if p.as_os_str().as_encoded_bytes().as_ptr() == storage));
        Ok(())
    }

    #[test]
    fn long_path_uses_official_suffix_and_native_boundary() -> io::Result<()> {
        let original = PathBuf::from(format!("/var/run/gnunet/{}/b/more/socket", "a".repeat(120)));
        assert_eq!(
            shorten_unixpath(Cow::Owned(original))?.as_ref(),
            Path::new("/var/run/gnunetQKS1FJR8T9PWDCJB")
        );
        let capacity = gnunet_native::network::unix_address_layout().path_bytes;
        let prefix = "x".repeat(capacity - 1 - SUFFIX_BYTES);
        let original = PathBuf::from(format!("{prefix}/{}", "y".repeat(SUFFIX_BYTES)));
        let shortened = shorten_unixpath(Cow::Owned(original))?;
        let bytes = shortened.as_os_str().as_encoded_bytes();
        assert_eq!(bytes.len(), capacity - 1);
        assert!(bytes.starts_with(prefix.as_bytes()));
        let no_slash = PathBuf::from("z".repeat(capacity));
        assert_eq!(
            shorten_unixpath(Cow::Owned(no_slash))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        Ok(())
    }
}

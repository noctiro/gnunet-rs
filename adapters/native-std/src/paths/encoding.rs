//! Bounded native path validation and lossless UTF-16 encoding.
use std::{ffi::OsStr, io, os::windows::ffi::OsStrExt, path::Path};
pub(super) const MAX_PATH_UNITS: usize = 32767;
const MAX_COMPONENT_UNITS: usize = 255;

/// Validate one ordinary Win32 file or directory name without accessing it.
///
/// This rejects normalized or reserved spellings. The filesystem still decides
/// whether two valid names identify the same entry.
///
/// # Errors
/// Returns `InvalidInput` for an empty, reserved or invalid Win32 component.
pub fn validate_win32_component(name: &OsStr) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ordinary Win32 file name required",
        )
    };
    let mut prefix = [0; b"CONOUT$".len()];
    let mut stem_length = 0;
    let mut trimmed_stem = 0;
    let mut in_stem = true;
    let mut last = 0;
    for (index, unit) in name.encode_wide().enumerate() {
        if index >= MAX_COMPONENT_UNITS
            || unit < 32
            || u8::try_from(unit).is_ok_and(|byte| b"\"*/:<>?\\|".contains(&byte))
        {
            return Err(invalid());
        }
        last = unit;
        in_stem &= unit != u16::from(b'.');
        if in_stem {
            if let Some(next) = prefix.get_mut(stem_length) {
                *next =
                    u8::try_from(unit).map_or(unit, |byte| u16::from(byte.to_ascii_uppercase()));
            }
            stem_length += 1;
            if unit != u16::from(b' ') {
                trimmed_stem = stem_length;
            }
        }
    }
    if last == 0 || last == u16::from(b' ') || last == u16::from(b'.') {
        return Err(invalid());
    }
    let Some(stem) = prefix.get(..trimmed_stem) else {
        return Ok(());
    };
    let equals =
        |wide: &[u16], ascii: &[u8]| wide.iter().copied().eq(ascii.iter().map(|b| u16::from(*b)));
    if [
        b"CON".as_slice(),
        b"PRN",
        b"AUX",
        b"NUL",
        b"CONIN$",
        b"CONOUT$",
    ]
    .iter()
    .any(|device| equals(stem, device))
        || stem.len() == 4
            && (equals(&stem[..3], b"COM") || equals(&stem[..3], b"LPT"))
            && matches!(stem[3], 49..=57 | 0xb9 | 0xb2 | 0xb3)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn native_path_length(path: &Path) -> io::Result<usize> {
    let mut length = 0;
    for unit in path.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in native file path",
            ));
        }
        length += 1;
        if length > MAX_PATH_UNITS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native path exceeds UTF-16 bound",
            ));
        }
    }
    Ok(length)
}

/// Resolve a native path into one owned NUL-terminated UTF-16 buffer. Embedded
/// NUL and paths above 32767 code units are refused. Long ordinary drive/UNC
/// paths gain a verbatim prefix; existing verbatim namespaces are preserved.
/// This performs no file access and no Unicode replacement or UTF-8 conversion.
pub fn absolute_wide_path(path: &Path) -> io::Result<Vec<u16>> {
    use std::path::{Component, Prefix};
    native_path_length(path)?;
    let absolute = std::path::absolute(path)?;
    let length = native_path_length(&absolute)?;
    // Extend long ordinary drive/UNC paths without rewriting verbatim namespaces.
    let (prefix, skip) = if length >= 260 {
        match absolute.components().next() {
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_)) => ("\\\\?\\", 0),
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::UNC(..)) => {
                ("\\\\?\\UNC\\", 2)
            }
            _ => ("", 0),
        }
    } else {
        ("", 0)
    };
    let length = length + prefix.len() - skip;
    if length > MAX_PATH_UNITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "native path exceeds UTF-16 bound",
        ));
    }
    let mut wide = Vec::new();
    wide.try_reserve_exact(length + 1)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    wide.extend(prefix.encode_utf16());
    wide.extend(absolute.as_os_str().encode_wide().skip(skip));
    wide.push(0);
    Ok(wide)
}

//! Validate native spelling before Path::components can normalize unsafe names.
use super::invalid_name;
use crate::{Error, Result};
use std::{
    ffi::OsStr,
    path::{Component, Components, Path},
};
pub(crate) const MAX_UNITS: usize = 4096;
const MAX_COMPONENTS: usize = 128;
fn spelling(units: impl Iterator<Item = u32>) -> Result<()> {
    let mut length = 0;
    let mut component = 0;
    let mut dots = 0;
    let mut first = 0;
    for unit in units {
        length += 1;
        if length > MAX_UNITS {
            return Err(Error::Limit);
        }
        if unit == 0 {
            return Err(invalid_name());
        }
        #[cfg(unix)]
        if unit == u32::from(b'\\') {
            return Err(invalid_name());
        }
        #[cfg(windows)]
        if unit == u32::from(b':') {
            return Err(invalid_name());
        }
        if unit == u32::from(b'/') || cfg!(windows) && unit == u32::from(b'\\') {
            if component == 0 || component == dots && component <= 2 {
                return Err(invalid_name());
            }
            component = 0;
            dots = 0;
        } else {
            if component == 0 {
                first = unit;
            }
            if component == 1
                && first <= 127
                && (first as u8).is_ascii_alphabetic()
                && unit == u32::from(b':')
            {
                return Err(invalid_name());
            }
            component += 1;
            dots += usize::from(unit == u32::from(b'.'));
        }
    }
    if component == 0 || component == dots && component <= 2 {
        return Err(invalid_name());
    }
    Ok(())
}
fn check_spelling(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        spelling(
            path.as_os_str()
                .as_bytes()
                .iter()
                .map(|byte| u32::from(*byte)),
        )?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        spelling(path.as_os_str().encode_wide().map(u32::from))?;
    }
    Ok(())
}

fn checked_component(part: Component<'_>) -> Result<&OsStr> {
    let Component::Normal(name) = part else {
        return Err(invalid_name());
    };
    #[cfg(windows)]
    gnunet_native::paths::validate_win32_component(name).map_err(|_| invalid_name())?;
    Ok(name)
}

pub(crate) fn components(path: &Path) -> Result<CheckedComponents<'_>> {
    check_spelling(path)?;
    let parts = path.components();
    for (index, part) in parts.clone().enumerate() {
        checked_component(part)?;
        if index == MAX_COMPONENTS {
            return Err(Error::Limit);
        }
    }
    Ok(CheckedComponents(parts))
}

/// A borrowed native path, validated in full before any of its parts are used.
#[derive(Clone)]
pub(crate) struct CheckedComponents<'a>(Components<'a>);

impl<'a> Iterator for CheckedComponents<'a> {
    type Item = &'a OsStr;

    fn next(&mut self) -> Option<Self::Item> {
        match self.0.next()? {
            Component::Normal(name) => Some(name),
            _ => None,
        }
    }
}

pub(super) fn split_file(path: &Path) -> Result<(&OsStr, CheckedComponents<'_>)> {
    let mut parts = components(path)?;
    let Some(Component::Normal(name)) = parts.0.next_back() else {
        return Err(invalid_name());
    };
    Ok((name, parts))
}

/// Interpret an already validated protocol basename for the native filesystem.
/// Windows accepts actual UTF-8; internal WTF-8/local encodings never decode
/// peer-supplied names. Unix preserves the protocol's original basename bytes.
#[cfg(feature = "service")]
pub(crate) fn from_protocol_name(bytes: &[u8]) -> Result<&OsStr> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(OsStr::from_bytes(bytes))
    }
    #[cfg(windows)]
    {
        std::str::from_utf8(bytes)
            .map(OsStr::new)
            .map_err(|_| Error::Protocol(gnunet_types::Error::InvalidInput))
    }
}

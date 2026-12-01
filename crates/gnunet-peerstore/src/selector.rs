//! Compact immutable selectors for iteration and live monitors.

use crate::Filter;
use core::fmt;
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use triomphe::ThinArc;

#[derive(Clone, Copy)]
struct Layout {
    peer: Option<[u8; 32]>,
    subsystem_end: u16,
    end: u16,
    exact_key: bool,
}

impl Layout {
    fn filter(self, bytes: &[u8]) -> Filter<'_> {
        let (subsystem, key) = bytes.split_at(usize::from(self.subsystem_end));
        Filter {
            peer: self.peer,
            subsystem: Some(subsystem),
            key: self.exact_key.then_some(key),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct SelectorInput<'a> {
    layout: Layout,
    subsystem: &'a [u8],
    key: &'a [u8],
}

impl<'a> SelectorInput<'a> {
    pub(super) fn new(filter: Filter<'a>) -> Result<Self, Error> {
        let subsystem = filter.subsystem.ok_or(Error::InvalidInput)?;
        let key = filter.key.unwrap_or_default();
        let length = subsystem
            .len()
            .checked_add(key.len())
            .ok_or(Error::Overflow)?;
        Ok(Self {
            layout: Layout {
                peer: filter.peer,
                subsystem_end: u16::try_from(subsystem.len()).map_err(|_| Error::TooLarge)?,
                end: u16::try_from(length).map_err(|_| Error::TooLarge)?,
                exact_key: filter.key.is_some(),
            },
            subsystem,
            key,
        })
    }

    pub(super) fn len(self) -> usize {
        usize::from(self.layout.end)
    }
}

#[cfg(feature = "alloc")]
type SharedSelector = ThinArc<Layout, u8>;

/// Independent immutable input for one admitted storage scan.
#[cfg(feature = "alloc")]
pub struct ScanQuery {
    selector: SharedSelector,
    after: u64,
}

#[cfg(feature = "alloc")]
impl ScanQuery {
    /// Exact selector of the original operation, including absent and empty fields.
    #[must_use]
    pub fn filter(&self) -> Filter<'_> {
        self.selector.header.header.filter(&self.selector.slice)
    }

    /// Return only records with a newer UID than this cursor.
    #[must_use]
    pub const fn after(&self) -> u64 {
        self.after
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for ScanQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanQuery")
            .field("after", &self.after)
            .field("selector_bytes", &self.selector.slice.len())
            .finish()
    }
}

pub(super) struct SelectorSlot<'a>(Storage<'a>);

enum Storage<'a> {
    Fixed {
        bytes: &'a mut [u8],
        layout: Option<Layout>,
    },
    #[cfg(feature = "alloc")]
    Growing {
        limit: usize,
        selector: Option<SharedSelector>,
    },
}

impl<'a> SelectorSlot<'a> {
    pub(super) const fn borrowed(bytes: &'a mut [u8]) -> Self {
        Self(Storage::Fixed {
            bytes,
            layout: None,
        })
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn lazy(limit: usize) -> Self {
        Self(Storage::Growing {
            limit,
            selector: None,
        })
    }

    pub(super) fn limit(&self) -> usize {
        match &self.0 {
            Storage::Fixed { bytes, .. } => bytes.len(),
            #[cfg(feature = "alloc")]
            Storage::Growing { limit, .. } => *limit,
        }
    }

    pub(super) fn retain(&mut self, input: SelectorInput<'_>) -> Result<(), Error> {
        if input.len() > self.limit() {
            return Err(Error::Capacity);
        }
        match &mut self.0 {
            Storage::Fixed { bytes, layout } => {
                if layout.is_some() {
                    return Err(Error::Conflict);
                }
                let (subsystem, key) = bytes[..input.len()].split_at_mut(input.subsystem.len());
                subsystem.copy_from_slice(input.subsystem);
                key.copy_from_slice(input.key);
                *layout = Some(input.layout);
            }
            #[cfg(feature = "alloc")]
            Storage::Growing { selector, .. } => {
                if selector.is_some() {
                    return Err(Error::Conflict);
                }
                let bytes = (0..input.len()).map(|i| {
                    if i < input.subsystem.len() {
                        input.subsystem[i]
                    } else {
                        input.key[i - input.subsystem.len()]
                    }
                });
                *selector = Some(
                    SharedSelector::try_from_header_and_iter(input.layout, bytes)
                        .map_err(|_| Error::Capacity)?,
                );
            }
        }
        Ok(())
    }

    pub(super) fn filter(&self) -> Option<Filter<'_>> {
        match &self.0 {
            Storage::Fixed { bytes, layout } => {
                layout.map(|layout| layout.filter(&bytes[..usize::from(layout.end)]))
            }
            #[cfg(feature = "alloc")]
            Storage::Growing { selector, .. } => selector
                .as_ref()
                .map(|selector| selector.header.header.filter(&selector.slice)),
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn query(&self, after: u64) -> Result<ScanQuery, Error> {
        let selector = match &self.0 {
            Storage::Fixed { bytes, layout } => {
                let layout = layout.ok_or(Error::StaleGeneration)?;
                SharedSelector::try_from_header_and_slice(layout, &bytes[..usize::from(layout.end)])
                    .map_err(|_| Error::Capacity)?
            }
            Storage::Growing { selector, .. } => {
                selector.as_ref().ok_or(Error::StaleGeneration)?.clone()
            }
        };
        Ok(ScanQuery { selector, after })
    }

    pub(super) fn clear(&mut self) {
        match &mut self.0 {
            Storage::Fixed { layout, .. } => *layout = None,
            #[cfg(feature = "alloc")]
            Storage::Growing { selector, .. } => *selector = None,
        }
    }
}

impl fmt::Debug for SelectorSlot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelectorSlot")
            .field("limit", &self.limit())
            .finish_non_exhaustive()
    }
}

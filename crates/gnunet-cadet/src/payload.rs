//! One bounded payload slot, independent of the owning protocol record.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error;
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::{FrameView, SharedFrame};
#[cfg(feature = "alloc")]
use gnunet_wire::official::{OwnedFrame, cadet::DATA_PREFIX};
use zeroize::Zeroize;

pub(crate) enum Payload<'bytes> {
    Borrowed {
        bytes: &'bytes mut [u8],
        used: usize,
    },
    #[cfg(feature = "alloc")]
    Owned { limit: usize, bytes: Vec<u8> },
    // A retained payload includes the future IPC header; limit counts only its suffix.
    #[cfg(feature = "alloc")]
    OwnedIngress { limit: usize, bytes: Vec<u8> },
    #[cfg(feature = "shared-frame")]
    Shared { limit: usize, bytes: SharedFrame },
}

impl<'bytes> Payload<'bytes> {
    pub(crate) const fn borrowed(bytes: &'bytes mut [u8]) -> Self {
        Self::Borrowed { bytes, used: 0 }
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn lazy(limit: usize) -> Self {
        Self::Owned {
            limit,
            bytes: Vec::new(),
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn lazy_ingress(limit: usize) -> Self {
        Self::OwnedIngress {
            limit,
            bytes: Vec::new(),
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn use_ingress_storage(&mut self) {
        if let Self::Owned { limit, bytes } = self {
            debug_assert!(bytes.is_empty());
            *self = Self::lazy_ingress(*limit);
        }
    }

    pub(crate) fn limit(&self) -> usize {
        match self {
            Self::Borrowed { bytes, .. } => bytes.len(),
            #[cfg(feature = "alloc")]
            Self::Owned { limit, .. } | Self::OwnedIngress { limit, .. } => *limit,
            #[cfg(feature = "shared-frame")]
            Self::Shared { limit, .. } => *limit,
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed { bytes, used } => &bytes[..*used],
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => bytes,
            #[cfg(feature = "alloc")]
            Self::OwnedIngress { bytes, .. } => bytes.get(DATA_PREFIX..).unwrap_or_default(),
            #[cfg(feature = "shared-frame")]
            Self::Shared { bytes, .. } => bytes.bytes(),
        }
    }

    #[cfg(feature = "shared-frame")]
    pub(crate) fn try_share(&mut self) -> Result<Option<SharedFrame>, Error> {
        match self {
            Self::Borrowed { .. } | Self::OwnedIngress { .. } => Ok(None),
            Self::Shared { bytes, .. } => Ok(Some(bytes.clone())),
            Self::Owned { limit, bytes } => {
                if bytes.is_empty() {
                    return Err(Error::NotReady);
                }
                let original = OwnedFrame::new(core::mem::take(bytes));
                let shared = match SharedFrame::try_new(original) {
                    Ok(shared) => shared,
                    Err(rejected) => {
                        *bytes = rejected.value.into_bytes();
                        return Err(rejected.reason);
                    }
                };
                *self = Self::Shared {
                    limit: *limit,
                    bytes: shared.clone(),
                };
                Ok(Some(shared))
            }
        }
    }

    fn check_empty(&self, length: usize) -> Result<(), Error> {
        if !self.as_slice().is_empty() {
            return Err(Error::Conflict);
        }
        if length > self.limit() {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub(crate) fn reserve_empty(&mut self, length: usize) -> Result<(), Error> {
        self.check_empty(length)?;
        #[cfg(feature = "alloc")]
        match self {
            Self::Owned { bytes, .. } => bytes.try_reserve_exact(length),
            Self::OwnedIngress { bytes, .. } => {
                let extent = DATA_PREFIX.checked_add(length).ok_or(Error::Overflow)?;
                bytes.try_reserve_exact(extent - bytes.len())
            }
            _ => return Ok(()),
        }
        .map_err(|_| Error::Capacity)?;
        Ok(())
    }

    #[cfg(feature = "peer-engine")]
    pub(crate) fn prepare(&mut self, length: usize) -> Result<&mut [u8], Error> {
        self.reserve_empty(length)?;
        match self {
            Self::Borrowed { bytes, used } => {
                *used = length;
                Ok(&mut bytes[..length])
            }
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => {
                bytes.resize(length, 0);
                Ok(bytes)
            }
            #[cfg(feature = "alloc")]
            Self::OwnedIngress { bytes, .. } => {
                bytes.resize(DATA_PREFIX + length, 0);
                Ok(&mut bytes[DATA_PREFIX..])
            }
            #[cfg(feature = "shared-frame")]
            Self::Shared { .. } => Err(Error::Conflict),
        }
    }

    pub(crate) fn copy_from(&mut self, input: &[u8]) -> Result<(), Error> {
        self.reserve_empty(input.len())?;
        match self {
            Self::Borrowed { bytes, used } => {
                bytes[..input.len()].copy_from_slice(input);
                *used = input.len();
            }
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => bytes.extend_from_slice(input),
            #[cfg(feature = "alloc")]
            Self::OwnedIngress { bytes, .. } => {
                bytes.resize(DATA_PREFIX, 0);
                bytes.extend_from_slice(input);
            }
            #[cfg(feature = "shared-frame")]
            Self::Shared { .. } => return Err(Error::Conflict),
        }
        Ok(())
    }

    #[cfg(feature = "shared-frame")]
    pub(crate) fn retain_frame(&mut self, input: &mut FrameView<'_>) -> Result<(), Error> {
        if let Self::Owned { limit, .. } = self {
            let limit = *limit;
            self.check_empty(input.bytes().len())?;
            if let Some(bytes) = input.try_share_within(limit)? {
                *self = Self::Shared { limit, bytes };
                return Ok(());
            }
        }
        self.copy_from(input.bytes())
    }

    pub(crate) fn move_to(&mut self, destination: &mut Payload<'_>) -> Result<(), Error> {
        destination.check_empty(self.as_slice().len())?;
        #[cfg(feature = "alloc")]
        match (&mut *self, &mut *destination) {
            (
                Self::Owned { bytes: source, .. },
                Payload::Owned {
                    bytes: target,
                    limit,
                },
            ) if source.capacity() <= *limit => {
                *target = core::mem::take(source);
                return Ok(());
            }
            (
                Self::OwnedIngress { bytes: source, .. },
                Payload::OwnedIngress {
                    bytes: target,
                    limit,
                },
            ) if source.capacity().saturating_sub(DATA_PREFIX) <= *limit => {
                *target = core::mem::take(source);
                return Ok(());
            }
            _ => {}
        }
        destination.copy_from(self.as_slice())?;
        self.clear();
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn take_ingress_frame(
        &mut self,
        encode: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Option<OwnedFrame>, Error> {
        let Self::OwnedIngress { bytes, .. } = self else {
            return Ok(None);
        };
        encode(bytes)?;
        Ok(Some(OwnedFrame::new(core::mem::take(bytes))))
    }

    fn wipe(&mut self) {
        match self {
            Self::Borrowed { bytes, used } => {
                bytes[..*used].zeroize();
                *used = 0;
            }
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } | Self::OwnedIngress { bytes, .. } => {
                bytes.as_mut_slice().zeroize();
            }
            #[cfg(feature = "shared-frame")]
            Self::Shared { .. } => {}
        }
    }

    pub(crate) fn clear(&mut self) {
        self.wipe();
        #[cfg(feature = "alloc")]
        if let Self::Owned { bytes, .. } | Self::OwnedIngress { bytes, .. } = self {
            *bytes = Vec::new();
        }
        #[cfg(feature = "shared-frame")]
        if let Self::Shared { limit, .. } = self {
            *self = Self::lazy(*limit);
        }
    }
}

impl Drop for Payload<'_> {
    fn drop(&mut self) {
        self.wipe();
    }
}

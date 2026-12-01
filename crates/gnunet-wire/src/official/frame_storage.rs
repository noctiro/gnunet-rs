use super::{FrameInput, OwnedFrame};
use core::ops::Deref;
use gnunet_types::{Error, Rejected};
use triomphe::{Arc, UniqueArc};

/// A shareable view of an immutable allocation, wiped when its last owner drops.
#[derive(Clone, Debug)]
pub struct SharedFrame {
    body: Arc<OwnedFrame>,
}

impl SharedFrame {
    fn reserve() -> Result<UniqueArc<OwnedFrame>, Error> {
        UniqueArc::try_new(super::FrameBuffer::default().freeze()).map_err(|_| Error::Capacity)
    }

    fn commit(mut slot: UniqueArc<OwnedFrame>, body: OwnedFrame) -> Self {
        *slot = body;
        Self {
            body: slot.shareable(),
        }
    }

    /// Move the original body into a fallibly allocated reference count.
    /// Capacity refusal returns the original exclusive owner unchanged.
    pub fn try_new(frame: OwnedFrame) -> Result<Self, Rejected<OwnedFrame>> {
        match Self::reserve() {
            Ok(slot) => Ok(Self::commit(slot, frame)),
            Err(reason) => Err(Rejected {
                reason,
                value: frame,
            }),
        }
    }

    /// Share the original input allocation when it fits, or copy borrowed bytes.
    ///
    /// # Errors
    ///
    /// Capacity and allocation errors leave the input unchanged.
    pub fn try_retain(input: &mut FrameInput<'_>, capacity_limit: usize) -> Result<Self, Error> {
        let slot = Self::reserve()?;
        let (body, ()) = input.try_retain(capacity_limit, |_| Ok(()))?;
        Ok(Self::commit(slot, body))
    }

    /// Whether both handles keep the same original allocation alive.
    #[must_use]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.body, &other.body)
    }

    /// Original immutable bytes, independent of any recipient's write cursor.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.body.bytes()
    }

    /// Full capacity of the shared byte allocation, including unused space.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.body.retained_bytes()
    }

    /// Retain the original allocation while exposing only its suffix.
    ///
    /// Returns `None` when `offset` is beyond the visible bytes.
    #[must_use]
    pub fn tail(&self, offset: usize) -> Option<SharedFrameTail> {
        (offset <= self.bytes().len()).then(|| SharedFrameTail {
            frame: self.clone(),
            offset,
        })
    }
}

impl AsRef<[u8]> for SharedFrame {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// A suffix of shared bytes that keeps their complete allocation alive.
#[derive(Clone, Debug)]
pub struct SharedFrameTail {
    frame: SharedFrame,
    offset: usize,
}

impl SharedFrameTail {
    /// The visible suffix. Bytes before it never enter a recipient's frame.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.frame.bytes()[self.offset..]
    }

    /// The original buffer capacity, including bytes hidden by this view.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.frame.retained_bytes()
    }
}

impl From<SharedFrame> for SharedFrameTail {
    fn from(frame: SharedFrame) -> Self {
        Self { frame, offset: 0 }
    }
}

impl From<&SharedFrame> for SharedFrameTail {
    fn from(frame: &SharedFrame) -> Self {
        frame.clone().into()
    }
}

/// Owned bytes that can be made shareable, independent of framing and I/O.
#[derive(Debug)]
pub enum FrameStorage {
    /// Unique ownership without a reference count.
    Unique(OwnedFrame),
    /// One reference to immutable bytes shared with other recipients.
    Shared(SharedFrame),
}

impl FrameStorage {
    /// Store a prefix followed by the input frame. If the backing can fit both
    /// within the capacity limit, transfer it and wipe its unused leading bytes.
    /// Otherwise copy just the visible bytes. Allocate a reference count only
    /// when `shared` is requested.
    ///
    /// # Errors
    ///
    /// Size or allocation failure leaves the input and its backing unchanged.
    pub fn try_prepend(
        input: &mut FrameInput<'_>,
        prefix: &[u8],
        capacity_limit: usize,
        shared: bool,
    ) -> Result<Self, Error> {
        let length = prefix
            .len()
            .checked_add(input.bytes().len())
            .ok_or(Error::Overflow)?;
        if length > capacity_limit {
            return Err(Error::Capacity);
        }
        let reserve = || shared.then(SharedFrame::reserve).transpose();
        let (slot, body) = match input.try_reframe(prefix, capacity_limit, reserve)? {
            Some(reused) => reused,
            None => {
                let frame = OwnedFrame::copy_from_parts(prefix, input.bytes())?;
                if frame.retained_bytes() > capacity_limit {
                    return Err(Error::Capacity);
                }
                (reserve()?, frame)
            }
        };
        Ok(match slot {
            Some(slot) => Self::Shared(SharedFrame::commit(slot, body)),
            None => Self::Unique(body),
        })
    }

    /// Lend these immutable bytes and allow sharing their original allocation.
    #[must_use]
    pub fn view(&mut self) -> FrameView<'_> {
        FrameView(ViewStorage::Backed(self))
    }

    /// Share this original allocation without copying or changing its bytes.
    /// If reference count allocation fails, ownership remains unchanged.
    pub fn try_share(&mut self) -> Result<SharedFrame, Error> {
        match self {
            Self::Shared(frame) => Ok(frame.clone()),
            Self::Unique(frame) => {
                let slot = SharedFrame::reserve()?;
                let body = core::mem::replace(frame, super::FrameBuffer::default().freeze());
                let shared = SharedFrame::commit(slot, body);
                *self = Self::Shared(shared.clone());
                Ok(shared)
            }
        }
    }

    /// Replace the visible bytes in place if the allocation is exclusively
    /// held and has room. The headroom and capacity stay the same; a refusal
    /// leaves all bytes unchanged. The caller validates the new wire bytes.
    pub fn try_overwrite(&mut self, bytes: &[u8]) -> bool {
        let frame = match self {
            Self::Unique(frame) => Some(frame),
            Self::Shared(frame) => Arc::get_mut(&mut frame.body),
        };
        frame.is_some_and(|frame| frame.try_overwrite(bytes))
    }

    /// Original immutable frame bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Unique(frame) => frame.bytes(),
            Self::Shared(frame) => frame.bytes(),
        }
    }

    /// Original wire length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes().len()
    }

    /// Whether the supplied bytes are empty. An empty buffer is not a frame.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes().is_empty()
    }

    /// Full byte buffer capacity, including spare capacity. Shared references
    /// report the same allocation; summing them does not measure unique heap.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        match self {
            Self::Unique(frame) => frame.retained_bytes(),
            Self::Shared(frame) => frame.retained_bytes(),
        }
    }
}

impl From<OwnedFrame> for FrameStorage {
    fn from(frame: OwnedFrame) -> Self {
        Self::Unique(frame)
    }
}

impl From<SharedFrame> for FrameStorage {
    fn from(frame: SharedFrame) -> Self {
        Self::Shared(frame)
    }
}

impl Deref for FrameStorage {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.bytes()
    }
}

impl AsRef<[u8]> for FrameStorage {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}

/// Immutable wire bytes with optional access to their original allocation.
///
/// Sharing can change the ownership mode, but this view cannot replace bytes.
pub struct FrameView<'a>(ViewStorage<'a>);

enum ViewStorage<'a> {
    Borrowed(&'a [u8]),
    Backed(&'a mut FrameStorage),
}

impl core::fmt::Debug for FrameView<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FrameView")
            .field("len", &self.bytes().len())
            .finish_non_exhaustive()
    }
}

impl<'a> FrameView<'a> {
    /// Lend bytes whose backing allocation cannot be shared by a recipient.
    #[must_use]
    pub const fn borrowed(bytes: &'a [u8]) -> Self {
        Self(ViewStorage::Borrowed(bytes))
    }

    /// Borrow the exact original wire bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match &self.0 {
            ViewStorage::Borrowed(bytes) => bytes,
            ViewStorage::Backed(storage) => storage.bytes(),
        }
    }

    /// Share the allocation if its full capacity fits, including hidden prefix bytes.
    ///
    /// Borrowed bytes and oversized allocations return `None`.
    ///
    /// # Errors
    ///
    /// Reference count allocation failure leaves the exclusive owner unchanged.
    pub fn try_share_within(&mut self, capacity: usize) -> Result<Option<SharedFrame>, Error> {
        match &mut self.0 {
            ViewStorage::Backed(storage) if storage.retained_bytes() <= capacity => {
                storage.try_share().map(Some)
            }
            _ => Ok(None),
        }
    }
}

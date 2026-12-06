//! Mode-bound result interpretation; control markers never manufacture elements.
use crate::{Element, Error, ResultMode, Status};
use gnunet_service_runtime::framing::{FrameInput, OwnedFrame};
use gnunet_types::Error as Fault;

/// Immutable application element from an original SET response.
pub struct ElementOwned {
    element_type: u16,
    data: OwnedFrame,
}

impl ElementOwned {
    pub(crate) fn retain_suffix(
        mut input: FrameInput<'_>,
        element_type: u16,
        length: usize,
        capacity: usize,
    ) -> Result<Self, Error> {
        let start = input
            .bytes()
            .len()
            .checked_sub(length)
            .ok_or(Fault::Truncated)?;
        let data = if length == 0 {
            OwnedFrame::new(Vec::new())
        } else {
            input.skip_prefix(start)?;
            input.try_retain(capacity)?
        };
        Ok(Self { element_type, data })
    }

    /// Borrow the original type and payload without copying.
    #[must_use]
    pub fn as_element(&self) -> Element<'_> {
        Element {
            element_type: self.element_type,
            data: self.data.bytes(),
        }
    }
}

/// One result of an original SET operation.
///
/// Element variants preserve the exact application type and bytes, including
/// a zero-length value. Status-only variants carry no application element.
pub enum ResultValue {
    /// Ordinary element in FULL, REMOVED or ADDED mode.
    Element(ElementOwned),
    /// Element added to the local set in SYMMETRIC mode.
    AddLocal(ElementOwned),
    /// Element added to the remote set in SYMMETRIC mode.
    AddRemote(ElementOwned),
    /// Original operation failed.
    Failure,
    /// Nonterminal half-completion notification.
    HalfDone,
    /// Original operation completed.
    Done,
}

impl ResultValue {
    pub(crate) fn from_reply(
        mode: ResultMode,
        status: Status,
        retain: impl FnOnce() -> Result<ElementOwned, Error>,
    ) -> Result<Self, Error> {
        // The C API ignores the element fields on final statuses. Do the same
        // without allocating or exposing those fields as an application value.
        Ok(match status {
            Status::Failure => Self::Failure,
            Status::HalfDone => Self::HalfDone,
            Status::Done => Self::Done,
            Status::Ok if mode != ResultMode::Symmetric => Self::Element(retain()?),
            Status::AddLocal if mode == ResultMode::Symmetric => Self::AddLocal(retain()?),
            Status::AddRemote if mode == ResultMode::Symmetric => Self::AddRemote(retain()?),
            _ => return Err(Error::UnexpectedResult { mode, status }),
        })
    }

    /// Public status corresponding to this value.
    #[must_use]
    pub const fn status(&self) -> Status {
        match self {
            Self::Element(_) => Status::Ok,
            Self::AddLocal(_) => Status::AddLocal,
            Self::AddRemote(_) => Status::AddRemote,
            Self::Failure => Status::Failure,
            Self::HalfDone => Status::HalfDone,
            Self::Done => Status::Done,
        }
    }

    /// Original application element; a marker is `None`, an empty value is `Some`.
    #[must_use]
    pub const fn element(&self) -> Option<&ElementOwned> {
        match self {
            Self::Element(element) | Self::AddLocal(element) | Self::AddRemote(element) => {
                Some(element)
            }
            Self::Failure | Self::HalfDone | Self::Done => None,
        }
    }
}

//! Checked application requests and their original sensitive storage.

use super::{
    engine::Mode,
    memory::{Lease, Quota},
    records::capability,
};
use crate::{
    AttributeList,
    ipc::{Iteration, Request},
};
use alloc::rc::Rc;
use gnunet_gnsrecord::ZoneKey;
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, OwnedFrame, identity::SecretKeyView};

/// One decoded application frame. Only a start can take ownership of input storage.
pub enum Incoming<'a> {
    /// A new operation with the original checked wire bytes.
    Start(Start<'a>),
    /// A command for an existing iterator; its input storage is never retained.
    Control(Control),
}

impl<'a> Incoming<'a> {
    /// Validate a complete official RECLAIM frame before dispatch.
    ///
    /// # Errors
    /// Rejects invalid framing, unsupported messages and malformed fields.
    pub fn decode(input: FrameInput<'a>) -> Result<Self, Error> {
        let bytes = input.bytes();
        Ok(match Request::decode(bytes)? {
            Request::IterateNext { rid, kind } => Self::Control(Control::Next { rid, kind }),
            Request::IterateStop { rid, kind } => Self::Control(Control::Stop { rid, kind }),
            request => {
                let checked = Checked::from_request(bytes, request)?;
                Self::Start(Start { input, checked })
            }
        })
    }
}

/// An iterator command with its exact official family and request ID.
#[derive(Clone, Copy, Debug)]
pub enum Control {
    /// Grant one additional result.
    Next {
        /// The existing iterator's original request ID.
        rid: u32,
        /// The existing iterator's exact family.
        kind: Iteration,
    },
    /// Stop the existing iterator without a synthetic acknowledgment.
    Stop {
        /// The existing iterator's original request ID.
        rid: u32,
        /// The existing iterator's exact family.
        kind: Iteration,
    },
}

impl Control {
    /// The original iterator request ID.
    #[must_use]
    pub const fn request_id(self) -> u32 {
        match self {
            Self::Next { rid, .. } | Self::Stop { rid, .. } => rid,
        }
    }
}

/// A validated start frame offered for retention by a business job.
pub struct Start<'a> {
    pub(super) input: FrameInput<'a>,
    pub(super) checked: Checked,
}

impl Start<'_> {
    /// The candidate operation's original request ID before admission.
    #[must_use]
    pub const fn request_id(&self) -> u32 {
        self.checked.rid
    }
}

/// An extent within the complete, checked BE16 frame.
#[derive(Clone, Copy)]
struct Span {
    start: u16,
    end: u16,
}
impl Span {
    fn new(input: &[u8], value: &[u8]) -> Result<Self, Error> {
        let span = input.subslice_range(value).ok_or(Error::Conflict)?;
        Ok(Self {
            start: u16::try_from(span.start).map_err(|_| Error::TooLarge)?,
            end: u16::try_from(span.end).map_err(|_| Error::TooLarge)?,
        })
    }

    fn bytes(self, input: &[u8]) -> Result<&[u8], Error> {
        input
            .get(usize::from(self.start)..usize::from(self.end))
            .ok_or(Error::Conflict)
    }
}

#[derive(Clone, Copy)]
struct Issue {
    attributes: Span,
    count: u16,
    uri: Span,
}

pub(super) struct Checked {
    pub(super) mode: Mode,
    pub(super) rid: u32,
    pub(super) issuer: Option<ZoneKey>,
    key: Option<Span>,
    issue: Option<Issue>,
}

impl Checked {
    pub(super) fn from_request(bytes: &[u8], request: Request<'_>) -> Result<Self, Error> {
        let (mode, key) = match request {
            Request::StoreAttribute { key, .. } => (Mode::StoreAttribute, Some(key)),
            Request::StoreCredential { key, .. } => (Mode::StoreCredential, Some(key)),
            Request::DeleteAttribute { key, .. } => (Mode::DeleteAttribute, Some(key)),
            Request::DeleteCredential { key, .. } => (Mode::DeleteCredential, Some(key)),
            Request::IssueTicket { key, .. } => (Mode::Issue, Some(key)),
            Request::RevokeTicket { key, .. } => (Mode::Revoke, Some(key)),
            Request::ConsumeTicket { .. } => (Mode::Consume, None),
            Request::IterateStart { kind, key, .. } => (Mode::Iterate(kind), Some(key)),
            Request::IterateNext { .. } | Request::IterateStop { .. } => {
                return Err(Error::InvalidInput);
            }
        };
        let key = key
            .map(|key| Span::new(bytes, key.expose_serialized()))
            .transpose()?;
        let issue = if let Request::IssueTicket {
            uri, attributes, ..
        } = request
        {
            Some(Issue {
                attributes: Span::new(bytes, attributes.expose_serialized())?,
                count: u16::try_from(attributes.len()).map_err(|_| Error::TooLarge)?,
                uri: Span::new(bytes, uri.expose())?,
            })
        } else {
            None
        };
        // The consumer reads the issuer even for a failed result.
        let issuer = if let Request::ConsumeTicket { ticket, .. } = request {
            Some(capability(ticket)?.1)
        } else {
            None
        };
        Ok(Self {
            mode,
            rid: request.request_id(),
            issuer,
            key,
            issue,
        })
    }

    pub(super) fn validate_limits(&self, quota: &Quota) -> Result<(), Error> {
        if self
            .issue
            .is_some_and(|issue| usize::from(issue.count) > quota.limits.items)
        {
            return Err(Error::Capacity);
        }
        Ok(())
    }
}

/// The checked projections are bound to their exact immutable frame.
pub(super) struct Original {
    frame: OwnedFrame,
    _lease: Lease,
    rid: u32,
    key: Option<Span>,
    issue: Option<Issue>,
}

impl Original {
    pub(super) fn charge(quota: &Rc<Quota>, capacity: usize) -> Result<Lease, Error> {
        quota.reserve(
            capacity
                .checked_add(core::mem::size_of::<Self>())
                .ok_or(Error::Overflow)?,
        )
    }

    pub(super) const fn new(frame: OwnedFrame, lease: Lease, checked: Checked) -> Self {
        Self {
            frame,
            _lease: lease,
            rid: checked.rid,
            key: checked.key,
            issue: checked.issue,
        }
    }

    pub(super) const fn request_id(&self) -> u32 {
        self.rid
    }

    pub(super) fn request(&self) -> Result<Request<'_>, Error> {
        Request::decode(self.frame.bytes())
    }

    pub(super) fn key(&self) -> Result<SecretKeyView<'_>, Error> {
        let key = self
            .key
            .ok_or(Error::InvalidInput)?
            .bytes(self.frame.bytes())?;
        SecretKeyView::new(key)
    }

    pub(super) fn issue(&self) -> Result<(AttributeList<'_>, &[u8]), Error> {
        let issue = self.issue.ok_or(Error::Conflict)?;
        let bytes = self.frame.bytes();
        let attributes = issue.attributes.bytes(bytes)?;
        // The exact immutable span was checked as part of Request::decode.
        let attributes = AttributeList::from_checked_bytes(attributes, usize::from(issue.count));
        Ok((attributes, issue.uri.bytes(bytes)?))
    }
}

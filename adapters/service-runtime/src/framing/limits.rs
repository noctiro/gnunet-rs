//! Checked receive extents and outgoing queue budgets.

use super::{HEADER_LEN, MAX_MESSAGE_SIZE, ReadBounds};
use gnunet_types::Error;

/// Queue accounting selected by the enclosing domain's original budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accounting {
    /// Charge whole admitted frame lengths until each completes.
    Retained,
    /// Charge remaining wire bytes, reclaiming every actual positive write.
    /// Physical storage may still include one written prefix.
    Remaining,
}

/// Explicit queue resources; these fields carry no protocol meaning.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Budget {
    /// Maximum original frame records.
    pub frames: usize,
    /// Maximum charged wire bytes under the selected accounting policy.
    pub bytes: usize,
}

/// Original owner limits. A domain decides which messages may use extra budget.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Outgoing single-frame limit, from 4 through 65535. This also bounds
    /// total backing capacity beyond visible outgoing bytes and is the default
    /// receive limit.
    pub frame_bytes: usize,
    /// Ordinary shared frame/byte capacity.
    pub ordinary: Budget,
    /// Additional capacity, explicitly selected by the domain for control work.
    pub reserved: Budget,
    /// Domain's original wire-byte accounting policy.
    pub accounting: Accounting,
    /// Maximum bytes offered in one native read/write operation; nonzero.
    pub io_slice_bytes: usize,
}

impl Limits {
    /// Allow one outgoing frame up to `frame_bytes`, with no reserved credit.
    /// Charge the entire frame until its last byte is written. The same size
    /// bounds incoming frames unless the caller selects a separate receive limit.
    /// As with a struct literal, [`Self::validate`] or the stream constructor
    /// checks the frame size and I/O slice before use.
    #[must_use]
    pub const fn single_frame(frame_bytes: usize, io_slice_bytes: usize) -> Self {
        Self {
            frame_bytes,
            ordinary: Budget {
                frames: 1,
                bytes: frame_bytes,
            },
            reserved: Budget {
                frames: 0,
                bytes: 0,
            },
            accounting: Accounting::Retained,
            io_slice_bytes,
        }
    }

    /// Validate native frame/queue resources without allocating or opening IO.
    pub fn validate(self) -> Result<(), Error> {
        self.checked(self.frame_bytes).map(|_| ())
    }

    pub(super) fn checked(
        self,
        receive_frame_bytes: usize,
    ) -> Result<(SendLimits, ReadBounds), Error> {
        let receive = ReadBounds::new(HEADER_LEN..=receive_frame_bytes, self.io_slice_bytes)?;
        if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&self.frame_bytes)
            || self.ordinary.frames == 0
            || self.ordinary.bytes < HEADER_LEN
        {
            return Err(Error::Capacity);
        }
        let combined = combined_budget(
            self.ordinary,
            self.reserved,
            self.frame_bytes,
            self.accounting,
        )?;
        let send = SendLimits {
            ordinary: self.ordinary,
            combined,
            frame_bytes: self.frame_bytes,
            io_slice_bytes: self.io_slice_bytes,
            accounting: self.accounting,
        };
        Ok((send, receive))
    }
}

/// Queue budget selection, without inspecting any business message type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Use only ordinary limits.
    Ordinary,
    /// Use the ordinary limits plus the explicit additional budget.
    Reserved,
}

/// Validated, additive queue policy. A native receive limit is independent.
#[derive(Clone, Copy)]
pub(super) struct SendLimits {
    ordinary: Budget,
    combined: Budget,
    frame_bytes: usize,
    io_slice_bytes: usize,
    accounting: Accounting,
}

impl SendLimits {
    pub(super) fn with_reserved(self, reserved: Budget) -> Result<Self, Error> {
        let combined = combined_budget(self.ordinary, reserved, self.frame_bytes, self.accounting)?;
        Ok(Self { combined, ..self })
    }

    pub(super) const fn budget(&self, class: Class) -> Budget {
        match class {
            Class::Ordinary => self.ordinary,
            Class::Reserved => self.combined,
        }
    }

    pub(super) const fn frame_bytes(&self) -> usize {
        self.frame_bytes
    }

    pub(super) const fn io_slice_bytes(&self) -> usize {
        self.io_slice_bytes
    }

    pub(super) const fn accounting(&self) -> Accounting {
        self.accounting
    }
}

fn combined_budget(
    ordinary: Budget,
    reserved: Budget,
    frame_bytes: usize,
    accounting: Accounting,
) -> Result<Budget, Error> {
    let frames = ordinary
        .frames
        .checked_add(reserved.frames)
        .ok_or(Error::Capacity)?;
    let bytes = ordinary
        .bytes
        .checked_add(reserved.bytes)
        .ok_or(Error::Capacity)?;
    // A queue may retain this much extra backing, plus the written prefix of
    // one frame in remaining-byte accounting. Check both before adding rows.
    let overhead = match accounting {
        Accounting::Retained => frame_bytes,
        Accounting::Remaining => 2 * frame_bytes,
    };
    bytes.checked_add(overhead).ok_or(Error::Capacity)?;
    Ok(Budget { frames, bytes })
}

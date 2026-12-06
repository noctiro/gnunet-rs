//! Official STATISTICS IPC: exact framing and two NUL-terminated byte names.
//!
//! Sources: `src/service/statistics/statistics.h` and `gnunet-service-statistics.c`.

use super::{Frame, HEADER_LEN, MessageHeader, MessageType, message_type};
use gnunet_types::Error;

const VALUE_FIELDS_LEN: usize = 4 + 8;

/// Persistence flag in VALUE's UID; different from SET's persistence flag.
pub const PERSIST_BIT: u32 = 1 << 31;
/// SET changes the value by a signed delta when this bit is present.
pub const SET_RELATIVE: u32 = 1;
/// SET requests persistence when this bit is present.
pub const SET_PERSISTENT: u32 = 2;

/// A GET or WATCH selector. Empty subsystem/name means a wildcard for GET.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selector<'a> {
    /// Original subsystem bytes, without a terminator.
    pub subsystem: &'a [u8],
    /// Original statistic name bytes, without a terminator.
    pub name: &'a [u8],
}
impl Selector<'_> {
    /// Size of the two names with their NUL terminators, without reading their
    /// contents. A frame encoder separately rejects embedded NULs.
    pub fn encoded_names_len(self) -> Result<usize, Error> {
        self.subsystem
            .len()
            .checked_add(self.name.len())
            .and_then(|n| n.checked_add(2))
            .ok_or(Error::Overflow)
    }

    /// Validate the names and return the complete size of a GET or WATCH frame.
    pub fn encoded_len(self) -> Result<usize, Error> {
        Ok(self.header(message_type::STATISTICS_GET, 0)?.size())
    }

    fn header(self, kind: MessageType, fixed: usize) -> Result<MessageHeader, Error> {
        let name_bytes = self.encoded_names_len()?;
        let header = names_header(kind, fixed, name_bytes)?;
        if self.subsystem.contains(&0) || self.name.contains(&0) {
            return Err(Error::InvalidInput);
        }
        Ok(header)
    }

    fn encode_as(self, kind: MessageType, output: &mut [u8]) -> Result<usize, Error> {
        let header = self.header(kind, 0)?;
        encode_names(header, &[], self, output)
    }
    /// Encode an official GET, preserving the destination on rejected input.
    pub fn encode_get(self, output: &mut [u8]) -> Result<usize, Error> {
        self.encode_as(message_type::STATISTICS_GET, output)
    }
    /// Encode an official WATCH request; watch IDs follow connection request order.
    pub fn encode_watch(self, output: &mut [u8]) -> Result<usize, Error> {
        self.encode_as(message_type::STATISTICS_WATCH, output)
    }
}

fn names_header(
    kind: MessageType,
    fixed: usize,
    name_bytes: usize,
) -> Result<MessageHeader, Error> {
    MessageHeader::new(kind, fixed.checked_add(name_bytes).ok_or(Error::Overflow)?)
}

fn encode_names(
    header: MessageHeader,
    fixed: &[u8],
    names: Selector<'_>,
    output: &mut [u8],
) -> Result<usize, Error> {
    let frame = output.get_mut(..header.size()).ok_or(Error::Capacity)?;
    header.encode(frame)?;
    let (fields, name_bytes) = frame[HEADER_LEN..].split_at_mut(fixed.len());
    fields.copy_from_slice(fixed);
    write_names(names, name_bytes);
    Ok(header.size())
}

fn value_fields(first: u32, value: u64) -> [u8; VALUE_FIELDS_LEN] {
    let mut fields = [0; VALUE_FIELDS_LEN];
    fields[..4].copy_from_slice(&first.to_be_bytes());
    fields[4..].copy_from_slice(&value.to_be_bytes());
    fields
}

fn read_value(body: &[u8]) -> Result<(u32, u64, Selector<'_>), Error> {
    let (first, rest) = body.split_first_chunk().ok_or(Error::Truncated)?;
    let (value, names) = rest.split_first_chunk().ok_or(Error::Truncated)?;
    Ok((
        u32::from_be_bytes(*first),
        u64::from_be_bytes(*value),
        read_names(names)?,
    ))
}

fn write_names(selector: Selector<'_>, output: &mut [u8]) {
    let first = selector.subsystem.len();
    output[..first].copy_from_slice(selector.subsystem);
    output[first] = 0;
    output[first + 1..first + 1 + selector.name.len()].copy_from_slice(selector.name);
    output[first + 1 + selector.name.len()] = 0;
}
fn read_names(bytes: &[u8]) -> Result<Selector<'_>, Error> {
    let first = bytes
        .iter()
        .position(|b| *b == 0)
        .ok_or(Error::InvalidInput)?;
    let rest = bytes.get(first + 1..).ok_or(Error::Truncated)?;
    let second = rest
        .iter()
        .position(|b| *b == 0)
        .ok_or(Error::InvalidInput)?;
    if second + 1 != rest.len() {
        return Err(Error::InvalidInput);
    }
    Ok(Selector {
        subsystem: &bytes[..first],
        name: &rest[..second],
    })
}

/// One official VALUE response, borrowing its two names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Statistic<'a> {
    /// UID including its persistence bit, as sent by the service.
    pub raw_uid: u32,
    /// Unsigned stored value. Relative SET deltas use two's-complement encoding.
    pub value: u64,
    /// Subsystem/name owned by the input frame.
    pub selector: Selector<'a>,
}
impl Statistic<'_> {
    /// Stable connection-local UID without the persistence marker.
    #[must_use]
    pub const fn uid(self) -> u32 {
        self.raw_uid & !PERSIST_BIT
    }
    /// Whether this value is marked persistent.
    #[must_use]
    pub const fn persistent(self) -> bool {
        self.raw_uid & PERSIST_BIT != 0
    }
}

/// A GET response; END is the only successful completion indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response<'a> {
    /// One selected statistic.
    Value(Statistic<'a>),
    /// Exact, header-only STATISTICS_END.
    End,
}
impl<'a> Response<'a> {
    /// Decode one complete frame, rejecting invalid strings, trailing bytes and foreign types.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(bytes)?;
        let body = frame.payload();
        match frame.header().message_type() {
            message_type::STATISTICS_END if body.is_empty() => Ok(Self::End),
            message_type::STATISTICS_VALUE => {
                let (raw_uid, value, selector) = read_value(body)?;
                Ok(Self::Value(Statistic {
                    raw_uid,
                    value,
                    selector,
                }))
            }
            message_type::STATISTICS_END => Err(Error::InvalidInput),
            _ => Err(Error::Unsupported),
        }
    }

    /// Encoded size, including the common header. Name contents are checked
    /// by `encode`; sizing does not read the name bytes.
    pub fn encoded_len(self) -> Result<usize, Error> {
        match self {
            Self::End => Ok(HEADER_LEN),
            Self::Value(value) => Ok(names_header(
                message_type::STATISTICS_VALUE,
                VALUE_FIELDS_LEN,
                value.selector.encoded_names_len()?,
            )?
            .size()),
        }
    }

    /// Encode one official response; rejection preserves the destination.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::End => Frame::new(message_type::STATISTICS_END, &[])?.encode(output),
            Self::Value(value) => {
                let header = value
                    .selector
                    .header(message_type::STATISTICS_VALUE, VALUE_FIELDS_LEN)?;
                encode_names(
                    header,
                    &value_fields(value.raw_uid, value.value),
                    value.selector,
                    output,
                )
            }
        }
    }
}

/// Official SET message. Unknown flag bits are preserved as upstream does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Set<'a> {
    /// Statistic to change; SET does not use GET wildcard semantics.
    pub selector: Selector<'a>,
    /// SET_RELATIVE and/or SET_PERSISTENT.
    pub flags: u32,
    /// Absolute value or the two's-complement bit pattern of a signed delta.
    pub value: u64,
}
impl Set<'_> {
    /// Size of the header, flags and value before the two terminated names.
    pub const FIXED_SIZE: usize = HEADER_LEN + VALUE_FIELDS_LEN;

    fn header(selector: Selector<'_>) -> Result<MessageHeader, Error> {
        selector.header(message_type::STATISTICS_SET, VALUE_FIELDS_LEN)
    }

    /// Validate the names and return the complete SET size without encoding it.
    pub fn encoded_len(self) -> Result<usize, Error> {
        Self::encoded_len_for(self.selector)
    }

    /// Validate and size a SET before its flags or value are known.
    pub fn encoded_len_for(selector: Selector<'_>) -> Result<usize, Error> {
        Ok(Self::header(selector)?.size())
    }

    /// Encode the exact upstream SET layout, with preflight capacity validation.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        encode_names(
            Self::header(self.selector)?,
            &value_fields(self.flags, self.value),
            self.selector,
            output,
        )
    }
}

/// Encode the official disconnect/flush request. Its confirmation is a separate frame.
pub fn encode_disconnect(output: &mut [u8]) -> Result<usize, Error> {
    Frame::new(message_type::STATISTICS_DISCONNECT, &[])?.encode(output)
}
/// Validate the exact, header-only official disconnect confirmation.
pub fn confirm_disconnect(input: &[u8]) -> Result<(), Error> {
    let frame = Frame::decode(input)?;
    if frame.header().message_type() != message_type::STATISTICS_DISCONNECT_CONFIRM
        || !frame.payload().is_empty()
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Exact official WATCH_VALUE fields; no names or terminators follow this frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WatchValue {
    /// Raw server flags, including unknown future bits.
    pub flags: u32,
    /// Watch request number in this connection.
    pub wid: u32,
    /// Reserved upstream field. Normally zero; preserved on decode as the C
    /// client only diagnoses, rather than rejects, a nonzero value.
    pub reserved: u32,
    /// Current absolute unsigned statistic value.
    pub value: u64,
}
impl WatchValue {
    /// Complete official WATCH_VALUE frame size.
    pub const ENCODED_LEN: usize = HEADER_LEN + 3 * 4 + 8;

    /// Encode the raw flags and reserved field without changing either.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let header = MessageHeader::from_total_size(
            message_type::STATISTICS_WATCH_VALUE,
            Self::ENCODED_LEN,
        )?;
        let body = output.get_mut(..Self::ENCODED_LEN).ok_or(Error::Capacity)?;
        header.encode(body)?;
        let body = &mut body[HEADER_LEN..];
        body[..4].copy_from_slice(&self.flags.to_be_bytes());
        body[4..8].copy_from_slice(&self.wid.to_be_bytes());
        body[8..12].copy_from_slice(&self.reserved.to_be_bytes());
        body[12..].copy_from_slice(&self.value.to_be_bytes());
        Ok(Self::ENCODED_LEN)
    }

    /// Decode one exact WATCH_VALUE frame. The caller associates its WID with
    /// the original connection.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let frame = Frame::decode(input)?;
        if frame.header().message_type() != message_type::STATISTICS_WATCH_VALUE {
            return Err(Error::Unsupported);
        }
        let body = frame.payload();
        if frame.header().size() != Self::ENCODED_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            flags: u32::from_be_bytes(body[..4].try_into().map_err(|_| Error::Truncated)?),
            wid: u32::from_be_bytes(body[4..8].try_into().map_err(|_| Error::Truncated)?),
            reserved: u32::from_be_bytes(body[8..12].try_into().map_err(|_| Error::Truncated)?),
            value: u64::from_be_bytes(body[12..].try_into().map_err(|_| Error::Truncated)?),
        })
    }
    /// Persistence according to the pinned service's `notify_change`: bit 2.
    ///
    /// The v0.29.1 C client checks VALUE's high UID bit here instead, a source
    /// discrepancy. This method follows the bytes actually emitted by the
    /// official service, retaining raw flags for callers needing either view.
    #[must_use]
    pub const fn persistent(self) -> bool {
        self.flags & SET_PERSISTENT != 0
    }
}

/// A checked, complete official service request, borrowing the input names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    /// Absolute or relative update.
    Set(Set<'a>),
    /// Enumeration with empty-string wildcards.
    Get(Selector<'a>),
    /// Exact-name watch; empty names are literal here.
    Watch(Selector<'a>),
    /// Processing barrier acknowledged with DISCONNECT_CONFIRM.
    ///
    /// The upstream handler only acknowledges this message. Actual connection
    /// cleanup, and persistence on service shutdown, are separate operations.
    Disconnect,
}

impl<'a> Request<'a> {
    /// Validate framing and exactly two NUL-terminated names.
    ///
    /// Unknown SET flags are retained, as in the upstream C service.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(input)?;
        let body = frame.payload();
        match frame.header().message_type() {
            message_type::STATISTICS_SET => {
                let (flags, value, selector) = read_value(body)?;
                Ok(Self::Set(Set {
                    selector,
                    flags,
                    value,
                }))
            }
            message_type::STATISTICS_GET => Ok(Self::Get(read_names(body)?)),
            message_type::STATISTICS_WATCH => Ok(Self::Watch(read_names(body)?)),
            message_type::STATISTICS_DISCONNECT if body.is_empty() => Ok(Self::Disconnect),
            message_type::STATISTICS_DISCONNECT => Err(Error::InvalidInput),
            _ => Err(Error::Unsupported),
        }
    }
}

/// Encode the upstream processing-barrier acknowledgement.
///
/// This confirms prior request processing, not a durable filesystem commit.
pub fn encode_disconnect_confirmation(output: &mut [u8]) -> Result<usize, Error> {
    Frame::new(message_type::STATISTICS_DISCONNECT_CONFIRM, &[])?.encode(output)
}

//! Official GNUnet v0.29.1 PEERSTORE IPC. All scalars use network byte order.
//! The request id is the actual official per-MQ u32; no additional RID is used.
//! C string decoding follows the service's first-NUL semantics; encoding emits
//! canonical strings with one terminal NUL. Records never prove peer authority.
use super::{Frame, MessageHeader, MessageType, message_type as mt};
#[cfg(feature = "alloc")]
use super::{FrameBuffer, OwnedFrame};
use gnunet_types::Error;
/// Complete record prefix, before subsystem, key and arbitrary value bytes.
pub const RECORD_PREFIX: usize = 60;
/// Start-query prefix, before its two optional C strings.
pub const START_PREFIX: usize = 48;
/// Official maximum requested records per iteration/monitor credit increment.
pub const MAX_ROUND: u64 = 256;
/// Official public namespace for peer HELLO announcements.
pub const HELLO_SUBSYSTEM: &[u8] = b"peerstore";
/// Official PEERSTORE record key for HELLO URI frames.
pub const HELLO_KEY: &[u8] = b"peerstore-peer-hello-uri";
/// Canonical HELLO STORE and RECORD bytes preceding the value, including both string terminators.
pub const HELLO_RECORD_OVERHEAD: usize =
    RECORD_PREFIX + HELLO_SUBSYSTEM.len() + HELLO_KEY.len() + 2;
/// Official namespace for successfully validated transport address hints.
pub const TRANSPORT_URL_SUBSYSTEM: &[u8] = b"transport";
/// Official record key for transport communicator addresses, with a final NUL in the value.
pub const TRANSPORT_URL_KEY: &[u8] = b"transport-communicator-url";
/// Borrowed opaque cache record; HELLO is ordinary record data here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record<'a> {
    /// Claimed record key identity; not authenticated by this IPC struct.
    pub peer: [u8; 32],
    /// Absolute Unix microseconds; u64::MAX represents forever.
    pub expiry: u64,
    /// Responsible subsystem, without the terminal NUL; None means absent.
    pub subsystem: Option<&'a [u8]>,
    /// Record key, without the terminal NUL; None means absent.
    pub key: Option<&'a [u8]>,
    /// Uninterpreted record value, including zero bytes.
    pub value: &'a [u8],
}
/// Optional exact cache selectors. Empty string and absent selector differ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Filter<'a> {
    /// Optional exact claimed peer identity.
    pub peer: Option<[u8; 32]>,
    /// Optional exact subsystem bytes.
    pub subsystem: Option<&'a [u8]>,
    /// Optional exact key bytes.
    pub key: Option<&'a [u8]>,
}
impl Filter<'_> {
    /// Whether this opaque record matches every specified selector.
    #[must_use]
    pub fn matches(self, record: Record<'_>) -> bool {
        self.peer.is_none_or(|p| p == record.peer)
            && self.subsystem.is_none_or(|s| Some(s) == record.subsystem)
            && self.key.is_none_or(|k| Some(k) == record.key)
    }
}
/// Actual record envelope shared by STORE and RECORD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Envelope<'a> {
    /// Official request id; monitor notifications use zero.
    pub rid: u32,
    /// STORE option 1 replaces, all other raw values mean multiple in C.
    pub options: u32,
    /// Alignment field retained by the codec, ignored by C.
    pub reserved: u16,
    /// Original borrowed data.
    pub record: Record<'a>,
}

impl<'a> Envelope<'a> {
    /// Validate the fields and frame size before allocating STORE output.
    ///
    /// # Errors
    /// Refuses invalid strings or a record too large for an official frame.
    pub fn prepare_store(self) -> Result<RecordEncoding<'a>, Error> {
        RecordEncoding::new(self, mt::PEERSTORE_STORE)
    }

    /// Validate the fields and frame size before allocating RECORD output.
    ///
    /// # Errors
    /// Refuses invalid strings or a record too large for an official frame.
    pub fn prepare_record(self) -> Result<RecordEncoding<'a>, Error> {
        RecordEncoding::new(self, mt::PEERSTORE_RECORD)
    }

    /// Encode the STORE header and field lengths for this canonical record.
    ///
    /// Append the subsystem and key with their terminal NULs, then the value,
    /// to produce the same bytes as encoding a complete STORE.
    ///
    /// # Errors
    ///
    /// Refuses invalid strings or a record too large for an official frame.
    pub fn store_prefix(self) -> Result<[u8; RECORD_PREFIX], Error> {
        self.prepare_store()?.prefix()
    }

    /// Encode the RECORD prefix for a canonical record tail.
    ///
    /// # Errors
    ///
    /// Refuses invalid strings or a record too large for an official frame.
    pub fn record_prefix(self) -> Result<[u8; RECORD_PREFIX], Error> {
        self.prepare_record()?.prefix()
    }
}

/// Checked fields and wire length for one canonical STORE or RECORD.
///
/// The same value can reserve output and encode it without scanning the
/// subsystem and key again. It borrows the original record bytes.
pub struct RecordEncoding<'a> {
    envelope: Envelope<'a>,
    header: MessageHeader,
    strings: StringLengths,
}

impl<'a> RecordEncoding<'a> {
    fn new(envelope: Envelope<'a>, ty: MessageType) -> Result<Self, Error> {
        let strings = StringLengths::new(envelope.record.subsystem, envelope.record.key)?;
        let length = strings.frame_len(RECORD_PREFIX, envelope.record.value.len())?;
        Ok(Self {
            envelope,
            header: MessageHeader::from_total_size(ty, length)?,
            strings,
        })
    }

    /// The exact canonical frame length, including the common header.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.header.size()
    }

    /// Encode only the prefix, for a canonical tail retained elsewhere.
    ///
    /// # Errors
    /// Returns a codec error if the common header cannot be written.
    pub fn prefix(&self) -> Result<[u8; RECORD_PREFIX], Error> {
        let mut prefix = [0; RECORD_PREFIX];
        self.write_prefix(&mut prefix)?;
        Ok(prefix)
    }

    /// Encode the complete frame. Insufficient space leaves output unchanged.
    ///
    /// # Errors
    /// Returns a capacity error if the complete frame cannot fit.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        let length = self.encoded_len();
        let bytes = output.get_mut(..length).ok_or(Error::Capacity)?;
        let (prefix, tail) = bytes.split_first_chunk_mut().ok_or(Error::Capacity)?;
        self.write_prefix(prefix)?;
        let at = write_string(tail, 0, self.envelope.record.subsystem);
        let at = write_string(tail, at, self.envelope.record.key);
        tail[at..].copy_from_slice(self.envelope.record.value);
        Ok(length)
    }

    /// Materialize the frame in one allocation, appending each field once.
    ///
    /// # Errors
    /// Returns a capacity error if allocation fails.
    #[cfg(feature = "alloc")]
    pub fn encode_owned(&self) -> Result<OwnedFrame, Error> {
        let prefix = self.prefix()?;
        let record = self.envelope.record;
        let terminator =
            |value: Option<&[u8]>| -> &[u8] { if value.is_some() { &[0] } else { &[] } };
        let frame = FrameBuffer::copy_from_slices(
            &[
                &prefix,
                record.subsystem.unwrap_or_default(),
                terminator(record.subsystem),
                record.key.unwrap_or_default(),
                terminator(record.key),
                record.value,
            ],
            0,
        )?;
        Ok(frame.freeze())
    }

    fn write_prefix(&self, bytes: &mut [u8; RECORD_PREFIX]) -> Result<(), Error> {
        let e = self.envelope;
        self.header.encode(bytes)?;
        bytes[4..36].copy_from_slice(&e.record.peer);
        bytes[36..44].copy_from_slice(&e.record.expiry.to_be_bytes());
        bytes[44..48].copy_from_slice(&e.rid.to_be_bytes());
        bytes[48..52].copy_from_slice(&e.options.to_be_bytes());
        bytes[52..54].copy_from_slice(&self.strings.key.to_be_bytes());
        bytes[54..56].copy_from_slice(&(e.record.value.len() as u16).to_be_bytes());
        bytes[56..58].copy_from_slice(&self.strings.subsystem.to_be_bytes());
        bytes[58..60].copy_from_slice(&e.reserved.to_be_bytes());
        Ok(())
    }
}
/// Iterator creation; its implicit first round has one record of credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Iteration<'a> {
    /// Original official request id.
    pub rid: u32,
    /// Exact optional selectors.
    pub filter: Filter<'a>,
    /// Alignment field, ignored by C.
    pub reserved: u16,
}
/// A monitor uses its own actual MQ; MONITOR_NEXT has no request id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Monitor<'a> {
    /// Original diagnostic field; C notification records use zero regardless.
    pub rid: u32,
    /// Exact optional selectors.
    pub filter: Filter<'a>,
    /// Iterate existing records before actual MONITOR_SYNC.
    pub iterate_first: bool,
}
/// Every command registered by the pinned active service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    /// Store one record; result is emitted only from actual storage outcome.
    Store(Envelope<'a>),
    /// Start an official request-id iterator.
    IterateStart(Iteration<'a>),
    /// Grant another bounded round to that actual iterator.
    IterateNext {
        /// Original request id.
        rid: u32,
        /// Requested count; zero is invalid in the service.
        limit: u64,
    },
    /// Cancel matching iterator locally; unknown/finished ids are harmless.
    IterateStop {
        /// Original request id.
        rid: u32,
    },
    /// Start the one monitor allowed on this MQ.
    MonitorStart(Monitor<'a>),
    /// Add monitor credit; values above MAX_ROUND are clamped by the service.
    MonitorNext {
        /// Additional record credit.
        limit: u64,
    },
}
/// Actual service responses. GNUNET_OK is signed one, SYSERR is signed -1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response<'a> {
    /// A complete opaque cache record.
    Record(Envelope<'a>),
    /// Original actual STORE result.
    StoreResult {
        /// Original request id.
        rid: u32,
        /// Actual signed GNUnet result.
        result: i32,
    },
    /// End of this actual iterator, not a live-monitor termination.
    IterateEnd {
        /// Original request id.
        rid: u32,
        /// Actual signed GNUnet result.
        result: i32,
    },
    /// Initial monitor enumeration really reached the end.
    MonitorSync,
}
fn number<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Error> {
    b.get(at..at.checked_add(N).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?
        .try_into()
        .map_err(|_| Error::Truncated)
}
fn short(b: &[u8], at: usize) -> Result<usize, Error> {
    Ok(usize::from(u16::from_be_bytes(number(b, at)?)))
}
fn word(b: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(number(b, at)?))
}
fn long(b: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(number(b, at)?))
}
fn text(b: &[u8], at: usize, length: usize) -> Result<Option<&[u8]>, Error> {
    if length == 0 {
        return Ok(None);
    }
    let raw = b
        .get(at..at.checked_add(length).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?;
    if raw.last() != Some(&0) {
        return Err(Error::Malformed);
    }
    let end = raw.iter().position(|v| *v == 0).ok_or(Error::Malformed)?;
    Ok(Some(&raw[..end]))
}
fn string_len(s: Option<&[u8]>) -> Result<u16, Error> {
    match s {
        None => Ok(0),
        Some(s) => {
            if s.contains(&0) {
                return Err(Error::InvalidInput);
            }
            let n = s.len().checked_add(1).ok_or(Error::Overflow)?;
            u16::try_from(n).map_err(|_| Error::TooLarge)
        }
    }
}
struct StringLengths {
    subsystem: u16,
    key: u16,
}

impl StringLengths {
    fn new(subsystem: Option<&[u8]>, key: Option<&[u8]>) -> Result<Self, Error> {
        Ok(Self {
            subsystem: string_len(subsystem)?,
            key: string_len(key)?,
        })
    }

    fn frame_len(&self, prefix: usize, value_len: usize) -> Result<usize, Error> {
        let length = prefix
            .checked_add(usize::from(self.subsystem))
            .and_then(|n| n.checked_add(usize::from(self.key)))
            .and_then(|n| n.checked_add(value_len))
            .ok_or(Error::TooLarge)?;
        if length > super::MAX_MESSAGE_SIZE {
            return Err(Error::TooLarge);
        }
        Ok(length)
    }
}

fn control_frame(out: &mut [u8], ty: MessageType, size: usize) -> Result<&mut [u8], Error> {
    let header = MessageHeader::from_total_size(ty, size)?;
    let bytes = out.get_mut(..size).ok_or(Error::Capacity)?;
    bytes.fill(0);
    header.encode(bytes)?;
    Ok(bytes)
}
fn envelope(b: &[u8]) -> Result<Envelope<'_>, Error> {
    if b.len() < RECORD_PREFIX {
        return Err(Error::Truncated);
    }
    let ss = short(b, 56)?;
    let ks = short(b, 52)?;
    let vs = short(b, 54)?;
    if RECORD_PREFIX + ss + ks + vs != b.len() {
        return Err(Error::Malformed);
    }
    Ok(Envelope {
        rid: word(b, 44)?,
        options: word(b, 48)?,
        reserved: u16::from_be_bytes(number(b, 58)?),
        record: Record {
            peer: number(b, 4)?,
            expiry: long(b, 36)?,
            subsystem: text(b, 60, ss)?,
            key: text(b, 60 + ss, ks)?,
            value: &b[60 + ss + ks..],
        },
    })
}
fn filter(b: &[u8], ss: usize, ks: usize, set: usize) -> Result<Filter<'_>, Error> {
    if START_PREFIX + ss + ks > b.len() {
        return Err(Error::Truncated);
    }
    Ok(Filter {
        peer: if set != 0 { Some(number(b, 4)?) } else { None },
        subsystem: text(b, 48, ss)?,
        key: text(b, 48 + ss, ks)?,
    })
}
fn write_string(b: &mut [u8], at: usize, s: Option<&[u8]>) -> usize {
    match s {
        None => at,
        Some(s) => {
            b[at..at + s.len()].copy_from_slice(s);
            b[at + s.len()] = 0;
            at + s.len() + 1
        }
    }
}
impl<'a> Request<'a> {
    /// Decode one complete active official command without allocation.
    pub fn decode(b: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(b)?;
        let ty = frame.header().message_type();
        Ok(match ty {
            mt::PEERSTORE_STORE => Self::Store(envelope(b)?),
            mt::PEERSTORE_ITERATE_START => {
                if b.len() < 48 {
                    return Err(Error::Truncated);
                }
                Self::IterateStart(Iteration {
                    rid: word(b, 36)?,
                    reserved: u16::from_be_bytes(number(b, 44)?),
                    filter: filter(b, short(b, 42)?, short(b, 46)?, short(b, 40)?)?,
                })
            }
            mt::PEERSTORE_MONITOR_START => {
                if b.len() < 48 {
                    return Err(Error::Truncated);
                }
                Self::MonitorStart(Monitor {
                    rid: word(b, 36)?,
                    iterate_first: short(b, 46)? == 1,
                    filter: filter(b, short(b, 44)?, short(b, 40)?, short(b, 42)?)?,
                })
            }
            mt::PEERSTORE_ITERATE_NEXT if b.len() == 16 => Self::IterateNext {
                limit: long(b, 4)?,
                rid: word(b, 12)?,
            },
            mt::PEERSTORE_ITERATE_STOP if b.len() == 8 => Self::IterateStop { rid: word(b, 4)? },
            mt::PEERSTORE_MONITOR_NEXT if b.len() == 12 => Self::MonitorNext { limit: long(b, 4)? },
            mt::PEERSTORE_ITERATE_NEXT
            | mt::PEERSTORE_ITERATE_STOP
            | mt::PEERSTORE_MONITOR_NEXT => return Err(Error::Malformed),
            _ => return Err(Error::Unsupported),
        })
    }
    /// Exact canonical frame size; refusal occurs before output mutation.
    pub fn encoded_len(self) -> Result<usize, Error> {
        Ok(match self {
            Self::Store(e) => e.prepare_store()?.encoded_len(),
            Self::IterateStart(i) => {
                StringLengths::new(i.filter.subsystem, i.filter.key)?.frame_len(START_PREFIX, 0)?
            }
            Self::MonitorStart(m) => {
                StringLengths::new(m.filter.subsystem, m.filter.key)?.frame_len(START_PREFIX, 0)?
            }
            Self::IterateNext { .. } => 16,
            Self::IterateStop { .. } => 8,
            Self::MonitorNext { .. } => 12,
        })
    }
    /// Encode canonical official bytes; capacity/validation errors are atomic.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let b = match self {
            Self::Store(record) => return record.prepare_store()?.encode(out),
            Self::IterateStart(i) => {
                let strings = StringLengths::new(i.filter.subsystem, i.filter.key)?;
                let size = strings.frame_len(START_PREFIX, 0)?;
                let b = control_frame(out, mt::PEERSTORE_ITERATE_START, size)?;
                if let Some(p) = i.filter.peer {
                    b[4..36].copy_from_slice(&p);
                    b[40..42].copy_from_slice(&1u16.to_be_bytes())
                }
                b[36..40].copy_from_slice(&i.rid.to_be_bytes());
                b[42..44].copy_from_slice(&strings.subsystem.to_be_bytes());
                b[44..46].copy_from_slice(&i.reserved.to_be_bytes());
                b[46..48].copy_from_slice(&strings.key.to_be_bytes());
                let at = write_string(b, START_PREFIX, i.filter.subsystem);
                write_string(b, at, i.filter.key);
                b
            }
            Self::MonitorStart(m) => {
                let strings = StringLengths::new(m.filter.subsystem, m.filter.key)?;
                let size = strings.frame_len(START_PREFIX, 0)?;
                let b = control_frame(out, mt::PEERSTORE_MONITOR_START, size)?;
                if let Some(p) = m.filter.peer {
                    b[4..36].copy_from_slice(&p);
                    b[42..44].copy_from_slice(&1u16.to_be_bytes())
                }
                b[36..40].copy_from_slice(&m.rid.to_be_bytes());
                b[40..42].copy_from_slice(&strings.key.to_be_bytes());
                b[44..46].copy_from_slice(&strings.subsystem.to_be_bytes());
                let first = if m.iterate_first { 1_u16 } else { 0_u16 };
                b[46..48].copy_from_slice(&first.to_be_bytes());
                let at = write_string(b, START_PREFIX, m.filter.subsystem);
                write_string(b, at, m.filter.key);
                b
            }
            Self::IterateNext { rid, limit } => {
                let b = control_frame(out, mt::PEERSTORE_ITERATE_NEXT, 16)?;
                b[4..12].copy_from_slice(&limit.to_be_bytes());
                b[12..16].copy_from_slice(&rid.to_be_bytes());
                b
            }
            Self::IterateStop { rid } => {
                let b = control_frame(out, mt::PEERSTORE_ITERATE_STOP, 8)?;
                b[4..8].copy_from_slice(&rid.to_be_bytes());
                b
            }
            Self::MonitorNext { limit } => {
                let b = control_frame(out, mt::PEERSTORE_MONITOR_NEXT, 12)?;
                b[4..12].copy_from_slice(&limit.to_be_bytes());
                b
            }
        };
        Ok(b.len())
    }
}
impl<'a> Response<'a> {
    /// Decode one complete official response, preserving signed results.
    pub fn decode(b: &'a [u8]) -> Result<Self, Error> {
        let ty = Frame::decode(b)?.header().message_type();
        Ok(match ty {
            mt::PEERSTORE_RECORD => Self::Record(envelope(b)?),
            mt::PEERSTORE_STORE_RESULT if b.len() == 12 => Self::StoreResult {
                rid: word(b, 4)?,
                result: word(b, 8)? as i32,
            },
            mt::PEERSTORE_ITERATE_END if b.len() == 12 => Self::IterateEnd {
                rid: word(b, 4)?,
                result: word(b, 8)? as i32,
            },
            mt::PEERSTORE_MONITOR_SYNC if b.len() == 4 => Self::MonitorSync,
            mt::PEERSTORE_STORE_RESULT | mt::PEERSTORE_ITERATE_END | mt::PEERSTORE_MONITOR_SYNC => {
                return Err(Error::Malformed);
            }
            _ => return Err(Error::Unsupported),
        })
    }
    /// Exact complete canonical frame size.
    pub fn encoded_len(self) -> Result<usize, Error> {
        match self {
            Self::Record(e) => Ok(e.prepare_record()?.encoded_len()),
            Self::StoreResult { .. } | Self::IterateEnd { .. } => Ok(12),
            Self::MonitorSync => Ok(4),
        }
    }
    /// Encode exact official output, after complete size validation.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let ty = match self {
            Self::Record(record) => return record.prepare_record()?.encode(out),
            Self::StoreResult { .. } => mt::PEERSTORE_STORE_RESULT,
            Self::IterateEnd { .. } => mt::PEERSTORE_ITERATE_END,
            Self::MonitorSync => mt::PEERSTORE_MONITOR_SYNC,
        };
        let b = control_frame(out, ty, self.encoded_len()?)?;
        if let Self::StoreResult { rid, result } | Self::IterateEnd { rid, result } = self {
            b[4..8].copy_from_slice(&rid.to_be_bytes());
            b[8..12].copy_from_slice(&result.to_be_bytes());
        }
        Ok(b.len())
    }
}

//! EDNS control fields from the OPT pseudo-record.

use crate::{Error, RData, Record, Type, record::Write};

/// One OPT pseudo-record's wire fields. The control word has no expiration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opt<'a> {
    /// Advertised UDP payload size from the class field.
    pub udp_payload_size: u16,
    /// Upper eight bits of the twelve-bit DNS response code.
    pub extended_rcode: u8,
    /// EDNS protocol version, including values not handled by the caller.
    pub version: u8,
    /// Original sixteen option flag bits.
    pub flags: u16,
    /// Exact uninterpreted EDNS option bytes.
    pub options: &'a [u8],
}

impl<'a> Opt<'a> {
    /// Owner, type, size, control word and option length, excluding options.
    pub const HEADER_LEN: usize = 11;
    /// Client accepts DNSSEC records.
    pub const DNSSEC_OK: u16 = 0x8000;

    /// Whether the sender advertised support for DNSSEC records.
    pub const fn dnssec_ok(self) -> bool {
        self.flags & Self::DNSSEC_OK != 0
    }

    pub(crate) const fn from_wire(size: u16, control: u32, options: &'a [u8]) -> Self {
        let [extended_rcode, version, high, low] = control.to_be_bytes();
        Self {
            udp_payload_size: size,
            extended_rcode,
            version,
            flags: u16::from_be_bytes([high, low]),
            options,
        }
    }

    /// Encode the complete OPT with a root owner and raw control word. Place
    /// it in the packet's Additional section. Refusal leaves output unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let length = u16::try_from(self.options.len()).map_err(|_| Error::TooLarge)?;
        let written = Self::HEADER_LEN
            .checked_add(usize::from(length))
            .ok_or(Error::Overflow)?;
        if written > output.len() {
            return Err(Error::Capacity);
        }
        let mut writer = Write::new(output);
        writer.byte(0);
        writer.u16(Type::OPT.0);
        writer.u16(self.udp_payload_size);
        writer.byte(self.extended_rcode);
        writer.byte(self.version);
        writer.u16(self.flags);
        writer.u16(length);
        writer.bytes(self.options);
        Ok(written)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Observation<'a> {
    Absent,
    Present(Opt<'a>),
    Malformed,
}

impl<'a> Observation<'a> {
    pub(crate) fn observe_opt(&mut self, additional: bool, record: Record<'a>, control: u32) {
        *self = match (*self, record.data) {
            (Self::Absent, RData::Raw(options)) if additional && record.name.wire() == [0] => {
                Self::Present(Opt::from_wire(record.class, control, options))
            }
            _ => Self::Malformed,
        };
    }

    pub(crate) const fn opt(self) -> Result<Option<Opt<'a>>, Error> {
        match self {
            Self::Absent => Ok(None),
            Self::Present(opt) => Ok(Some(opt)),
            Self::Malformed => Err(Error::Malformed),
        }
    }
}

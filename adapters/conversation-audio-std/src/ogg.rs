//! Pure Rust Ogg version0 framing/checksum. No codec/device/library is invoked.
use crate::{Error, Limits};
use crc::{CRC_32_MPEG_2, Crc, Table};
use gnunet_types::Error as Fault;
use zeroize::Zeroizing;

static CRC: Crc<u32, Table<16>> = Crc::<u32, Table<16>>::new(&CRC_32_MPEG_2);

/// Actual non-reflected Ogg CRC, initial0/no final xor, with bytes22..26 zeroed.
/// This is an integrity checksum, never authentication or GNUnet's CRC32_N.
pub fn checksum(page: &[u8]) -> u32 {
    let (header, rest) = page.split_at(page.len().min(22));
    let masked = rest.len().min(4);
    let mut digest = CRC.digest_with_initial(0);
    digest.update(header);
    digest.update(&[0; 4][..masked]);
    digest.update(&rest[masked..]);
    digest.finalize()
}
fn le32(b: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        b.get(at..at + 4)
            .ok_or(Fault::Truncated)?
            .try_into()
            .map_err(|_| Fault::Truncated)?,
    ))
}
fn le64(b: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        b.get(at..at + 8)
            .ok_or(Fault::Truncated)?
            .try_into()
            .map_err(|_| Fault::Truncated)?,
    ))
}
fn check_header(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 27 {
        return Err(Fault::Truncated.into());
    }
    if bytes.get(..4) != Some(b"OggS") || bytes[4] != 0 || bytes[5] & !7 != 0 {
        return Err(Error::Ogg("capture/version/flags"));
    }
    Ok(())
}

fn page_len(laces: &[u8]) -> usize {
    27 + laces.len() + laces.iter().copied().map(usize::from).sum::<usize>()
}

fn check_checksum(bytes: &[u8]) -> Result<(), Error> {
    if checksum(bytes) != le32(bytes, 22)? {
        return Err(Error::Checksum);
    }
    Ok(())
}

/// An exact checksum-checked borrowed original Ogg page.
pub struct Page<'a> {
    bytes: &'a [u8],
    header: usize,
}
impl<'a> Page<'a> {
    /// Validate one whole original page before exposing its lacing/body.
    pub fn decode(bytes: &'a [u8], limits: Limits) -> Result<Self, Error> {
        check_header(bytes)?;
        let header = 27 + usize::from(bytes[26]);
        let laces = bytes.get(27..header).ok_or(Fault::Truncated)?;
        let len = page_len(laces);
        if len > limits.page_bytes {
            return Err(Fault::Capacity.into());
        }
        if len != bytes.len() {
            return Err(Fault::Malformed.into());
        }
        check_checksum(bytes)?;
        Ok(Self { bytes, header })
    }
    /// Exact actual header flags (continued1/BOS2/EOS4).
    pub const fn flags(&self) -> u8 {
        self.bytes[5]
    }
    /// Actual little-endian original stream serial.
    pub fn serial(&self) -> Result<u32, Error> {
        le32(self.bytes, 14)
    }
    /// Original modulo32-bit page sequence number.
    pub fn sequence(&self) -> Result<u32, Error> {
        le32(self.bytes, 18)
    }
    /// Original48k samples per channel; u64::MAX means no completed packet.
    pub fn granule(&self) -> Result<u64, Error> {
        le64(self.bytes, 6)
    }
    /// Actual original lacing values.
    pub fn laces(&self) -> &'a [u8] {
        &self.bytes[27..self.header]
    }
    /// Exact original page body.
    pub fn body(&self) -> &'a [u8] {
        &self.bytes[self.header..]
    }
}
/// Actual bounded framing progress; resync never fabricates audio or headers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    /// More bytes are required for this same original page.
    NeedInput,
    /// One exact verified page can now be borrowed and consumed.
    Ready,
    /// One bad capture-prefix byte was discarded within the finite budget.
    Resynchronized,
}
#[derive(Clone, Copy)]
enum Phase {
    Header,
    Body { end: usize },
    Ready,
}

/// Incremental byte-stream page owner, independent of helper-frame boundaries.
pub struct Pages {
    bytes: Zeroizing<Vec<u8>>,
    limits: Limits,
    phase: Phase,
    skipped: usize,
}
impl Pages {
    /// Construct empty page storage; no input is parsed or provider called.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        Ok(Self {
            bytes: Zeroizing::new(Vec::new()),
            limits: limits.validate()?,
            phase: Phase::Header,
            skipped: 0,
        })
    }
    /// Consume only the needed prefix. Re-enter with remaining input, including
    /// empty input when internal header/lacing state can advance. A Ready page
    /// must be consumed before any more bytes are admitted.
    pub fn feed(&mut self, input: &[u8]) -> Result<(usize, Status), Error> {
        let target = match self.phase {
            Phase::Header if self.bytes.len() < 4 => 4,
            Phase::Header if self.bytes.len() < 27 => 27,
            Phase::Header => 27 + usize::from(self.bytes[26]),
            Phase::Body { end } => end,
            Phase::Ready => return Err(Fault::NotReady.into()),
        };
        if target > self.limits.page_bytes {
            return Err(Fault::Capacity.into());
        }
        let used = (target - self.bytes.len()).min(input.len());
        if target > self.bytes.capacity() {
            let additional = target - self.bytes.len();
            self.bytes
                .try_reserve_exact(additional)
                .map_err(|_| Fault::Capacity)?;
        }
        if self.bytes.capacity() > self.limits.page_bytes {
            return Err(Fault::Capacity.into());
        }
        self.bytes.extend_from_slice(&input[..used]);
        if self.bytes.len() != target {
            return Ok((used, Status::NeedInput));
        }
        if target == 4 && self.bytes.get(..4) != Some(b"OggS") {
            self.bytes.copy_within(1.., 0);
            let n = self.bytes.len() - 1;
            self.bytes[n] = 0;
            self.bytes.truncate(n);
            self.skipped = self.skipped.checked_add(1).ok_or(Fault::Overflow)?;
            if self.skipped > self.limits.resync_bytes {
                return Err(Error::Ogg("capture resynchronization budget"));
            }
            return Ok((used, Status::Resynchronized));
        }
        if matches!(self.phase, Phase::Header) {
            if target < 27 || target < 27 + usize::from(self.bytes[26]) {
                return Ok((used, Status::NeedInput));
            }
            let end = page_len(&self.bytes[27..]);
            self.phase = Phase::Body { end };
            if end != target {
                return Ok((used, Status::NeedInput));
            }
        }
        check_header(&self.bytes)?;
        check_checksum(&self.bytes)?;
        self.phase = Phase::Ready;
        self.skipped = 0;
        Ok((used, Status::Ready))
    }
    /// Borrow the actual original verified page until consume.
    pub fn page(&self) -> Result<Page<'_>, Error> {
        if !matches!(self.phase, Phase::Ready) {
            return Err(Fault::NotReady.into());
        }
        Ok(Page {
            bytes: &self.bytes,
            header: 27 + usize::from(self.bytes[26]),
        })
    }
    /// Release exactly the original handled page and erase its retained bytes.
    pub fn consume(&mut self) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Ready) {
            return Err(Fault::NotReady.into());
        }
        self.bytes.fill(0);
        self.bytes.clear();
        self.phase = Phase::Header;
        Ok(())
    }
    /// EOF is clean only at a real page boundary, never at a partial capture.
    pub fn finish(&self) -> Result<(), Error> {
        if !self.bytes.is_empty() {
            return Err(Error::Truncated {
                operation: "Ogg page",
                actual: self.bytes.len(),
                expected: 27,
            });
        }
        Ok(())
    }
}
/// Actual one-packet-per-page muxer, matching the selected ordinary recorder.
pub struct Mux {
    serial: u32,
    sequence: u32,
    bytes: Zeroizing<Vec<u8>>,
    limits: Limits,
}
impl Mux {
    /// Start one actual stream serial; the caller owns real serial selection.
    pub fn new(serial: u32, limits: Limits) -> Result<Self, Error> {
        Ok(Self {
            serial,
            sequence: 0,
            bytes: Zeroizing::new(Vec::new()),
            limits: limits.validate()?,
        })
    }
    /// Encode one whole original packet/page; no audio/codec result is invented.
    pub fn packet(&mut self, packet: &[u8], flags: u8, granule: u64) -> Result<&[u8], Error> {
        if flags & !6 != 0 {
            return Err(Fault::InvalidInput.into());
        }
        let segments = packet
            .len()
            .checked_div(255)
            .and_then(|n| n.checked_add(1))
            .ok_or(Fault::Overflow)?;
        if segments > 255 {
            return Err(Fault::TooLarge.into());
        }
        let header = 27 + segments;
        let total = header.checked_add(packet.len()).ok_or(Fault::Overflow)?;
        if total > self.limits.page_bytes
            || total.checked_add(4).ok_or(Fault::Overflow)? > self.limits.frame_bytes
        {
            return Err(Fault::TooLarge.into());
        }
        let next = self.sequence.checked_add(1).ok_or(Fault::Overflow)?;
        self.bytes.fill(0);
        self.bytes.clear();
        if total > self.bytes.capacity() {
            self.bytes
                .try_reserve_exact(total)
                .map_err(|_| Fault::Capacity)?;
        }
        if self.bytes.capacity() > self.limits.page_bytes {
            return Err(Fault::Capacity.into());
        }
        self.bytes.resize(total, 0);
        self.bytes[..4].copy_from_slice(b"OggS");
        self.bytes[5] = flags;
        self.bytes[6..14].copy_from_slice(&granule.to_le_bytes());
        self.bytes[14..18].copy_from_slice(&self.serial.to_le_bytes());
        self.bytes[18..22].copy_from_slice(&self.sequence.to_le_bytes());
        self.bytes[26] = u8::try_from(segments).map_err(|_| Fault::TooLarge)?;
        for value in &mut self.bytes[27..header - 1] {
            *value = 255;
        }
        self.bytes[header - 1] = u8::try_from(packet.len() % 255).map_err(|_| Fault::Overflow)?;
        self.bytes[header..].copy_from_slice(packet);
        let crc = checksum(&self.bytes);
        self.bytes[22..26].copy_from_slice(&crc.to_le_bytes());
        self.sequence = next;
        Ok(&self.bytes)
    }
}

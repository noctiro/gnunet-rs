use crate::{
    BlockHeader, Hello, HelloBuilder, Limits,
    address::{Record, URI_SEPARATOR, check_scheme},
};
#[cfg(feature = "alloc")]
use crate::{WorkspaceError, order::Ordered};
#[cfg(feature = "alloc")]
use core::cmp::Ordering;
use gnunet_crypto::{EddsaPublicKey, EddsaSignature};
use gnunet_types::Error;
use gnunet_wire::official::AbsoluteTime;
const PREFIX: &[u8] = b"gnunet://hello/";
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const HEX: &[u8; 16] = b"0123456789ABCDEF";
const INVALID_DIGIT: u8 = 32;
const BASE32_DIGITS: [u8; 128] = {
    let mut digits = [INVALID_DIGIT; 128];
    let mut i = 0;
    while i < ALPHABET.len() {
        digits[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    digits[b'O' as usize] = digits[b'0' as usize];
    digits[b'I' as usize] = digits[b'1' as usize];
    digits[b'L' as usize] = digits[b'1' as usize];
    digits[b'U' as usize] = digits[b'V' as usize];
    digits
};

pub(crate) fn parse<'a>(
    input: &[u8],
    storage: &'a mut [u8],
    limits: Limits,
) -> Result<Hello<'a>, Error> {
    Parsed::decode(input, limits)?.copy_into(storage, limits)
}

pub(super) struct Parsed<'a> {
    pub(super) header: BlockHeader,
    query: Option<&'a [u8]>,
}

impl<'a> Parsed<'a> {
    pub(super) fn decode(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        limits.check_input(input)?;
        if input.contains(&0) {
            return Err(Error::Malformed);
        }
        if !input
            .get(..PREFIX.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(PREFIX))
        {
            return Err(Error::Malformed);
        }
        let rest = &input[PREFIX.len()..];
        let first = rest
            .iter()
            .position(|b| *b == b'/')
            .ok_or(Error::Malformed)?;
        let after = &rest[first + 1..];
        let second = after
            .iter()
            .position(|b| *b == b'/')
            .ok_or(Error::Malformed)?;
        let mut peer = [0; 32];
        let mut signature = [0; 64];
        decode_base32(&rest[..first], &mut peer)?;
        decode_base32(&after[..second], &mut signature)?;
        let tail = &after[second + 1..];
        let (expiration, consumed) = decimal(tail)?;
        let query = match &tail[consumed..] {
            [] => None,
            [b'?', query @ ..] if !query.is_empty() => Some(query),
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            header: BlockHeader {
                peer: EddsaPublicKey::from_bytes(peer),
                signature: EddsaSignature::from_bytes(signature),
                expiration: AbsoluteTime::from_micros(expiration),
            },
            query,
        })
    }

    #[cfg(feature = "alloc")]
    pub(super) fn ordered(
        &self,
        limits: Limits,
    ) -> Result<Ordered<UrlAddress<'a>>, WorkspaceError> {
        Ordered::collect(self.addresses(), limits)
    }

    fn addresses(&self) -> impl Iterator<Item = Result<UrlAddress<'a>, Error>> {
        self.query
            .into_iter()
            .flat_map(|query| query.split(|byte| *byte == b'&'))
            .map(UrlAddress::decode)
    }

    pub(super) fn copy_into<'out>(
        self,
        storage: &'out mut [u8],
        limits: Limits,
    ) -> Result<Hello<'out>, Error> {
        let mut builder = HelloBuilder::new(storage, limits);
        for address in self.addresses() {
            builder.insert_record(address?)?;
        }
        Ok(builder.finish(self.header))
    }
}
fn decimal(bytes: &[u8]) -> Result<(u64, usize), Error> {
    let mut pos = 0;
    while bytes.get(pos).is_some_and(|b| ascii_space(*b)) {
        pos += 1;
    }
    let negative = bytes.get(pos) == Some(&b'-');
    if negative || bytes.get(pos) == Some(&b'+') {
        pos += 1;
    }
    let start = pos;
    let mut value = 0_u64;
    while let Some(b) = bytes.get(pos).filter(|b| b.is_ascii_digit()) {
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(*b - b'0')))
            .ok_or(Error::Overflow)?;
        pos += 1;
    }
    if pos == start {
        return Err(Error::Malformed);
    }
    if negative {
        value = 0_u64.wrapping_sub(value);
    }
    Ok((value, pos))
}
#[derive(Clone, Copy)]
pub(super) struct UrlAddress<'a> {
    part: &'a [u8],
    scheme_len: usize,
    plain_len: usize,
    body_len: usize,
}

impl<'a> UrlAddress<'a> {
    fn decode(part: &'a [u8]) -> Result<Self, Error> {
        let scheme_len = part
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or(Error::Malformed)?;
        check_scheme(&part[..scheme_len])?;
        let value = &part[scheme_len + 1..];
        let mut plain_len = value
            .iter()
            .position(|byte| *byte == b'%')
            .unwrap_or(value.len());
        let mut body_len = plain_len;
        if plain_len < value.len() {
            let mut terminated = false;
            // A decoded NUL ends the body, but the rest must still be valid input.
            for byte in PercentBytes::new(&value[plain_len..]) {
                terminated |= byte? == 0;
                body_len += usize::from(!terminated);
            }
            if body_len == value.len() {
                // None of the percent signs formed an escape.
                plain_len = body_len;
            }
        }
        if body_len == 0 {
            return Err(Error::Malformed);
        }
        Ok(Self {
            part,
            scheme_len,
            plain_len,
            body_len,
        })
    }

    fn value(self) -> &'a [u8] {
        &self.part[self.scheme_len + 1..]
    }

    fn decoded_body_from(self, offset: usize) -> impl Iterator<Item = u8> + 'a {
        PercentBytes::new(&self.value()[offset..])
            .take(self.body_len - offset)
            .map_while(Result::ok)
    }

    #[cfg(feature = "alloc")]
    fn compare_body(self, other: Self) -> Ordering {
        if self.plain_len == self.body_len && other.plain_len == other.body_len {
            return self.value()[..self.plain_len].cmp(&other.value()[..other.plain_len]);
        }
        let shared = self.plain_len.min(other.plain_len);
        self.value()[..shared]
            .cmp(&other.value()[..shared])
            .then_with(|| {
                self.decoded_body_from(shared)
                    .cmp(other.decoded_body_from(shared))
            })
    }
}

impl Record for UrlAddress<'_> {
    fn packed_len(self) -> usize {
        // Each decoded octet consumes at least one input octet. The packed
        // record adds just three bytes to the original scheme=value pair.
        self.scheme_len + URI_SEPARATOR.len() + self.body_len + 1
    }

    #[cfg(feature = "alloc")]
    fn compare(self, other: Self) -> Ordering {
        let scheme = &self.part[..self.scheme_len];
        let other_scheme = &other.part[..other.scheme_len];
        let shared = scheme.len().min(other_scheme.len());
        scheme[..shared]
            .cmp(&other_scheme[..shared])
            .then_with(|| {
                // If one scheme is a prefix of the other, ':' participates in the order.
                let next = |scheme: &[u8]| scheme.get(shared).copied().unwrap_or(b':');
                next(scheme).cmp(&next(other_scheme))
            })
            .then_with(|| self.compare_body(other))
    }

    fn write(self, output: &mut [u8]) {
        let (scheme, suffix) = output.split_at_mut(self.scheme_len);
        let (separator, suffix) = suffix.split_at_mut(URI_SEPARATOR.len());
        let (body, terminator) = suffix.split_at_mut(self.body_len);
        let (plain, escaped) = body.split_at_mut(self.plain_len);
        scheme.copy_from_slice(&self.part[..self.scheme_len]);
        separator.copy_from_slice(URI_SEPARATOR);
        plain.copy_from_slice(&self.value()[..self.plain_len]);
        for (out, byte) in escaped
            .iter_mut()
            .zip(self.decoded_body_from(self.plain_len))
        {
            *out = byte;
        }
        terminator[0] = 0;
    }
}
struct PercentBytes<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> PercentBytes<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
}
impl Iterator for PercentBytes<'_> {
    type Item = Result<u8, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        let byte = *self.bytes.get(self.pos)?;
        if byte != b'%' {
            self.pos += 1;
            return Some(Ok(byte));
        }
        if self.bytes.len() - self.pos < 3 {
            self.pos = self.bytes.len();
            return Some(Err(Error::Malformed));
        }
        // C sscanf("%2x") accepts a partial hexadecimal pair and skips leading
        // whitespace. The decoder always consumes exactly three original bytes.
        if let Some(value) = scan_hex(&self.bytes[self.pos + 1..]) {
            self.pos += 3;
            Some(Ok(value))
        } else {
            self.pos += 1;
            Some(Ok(b'%'))
        }
    }
}
fn scan_hex(mut bytes: &[u8]) -> Option<u8> {
    while bytes.first().is_some_and(|b| ascii_space(*b)) {
        bytes = &bytes[1..];
    }
    let field = &bytes[..bytes.len().min(2)];
    let negative = field.first() == Some(&b'-');
    let digits = if negative || field.first() == Some(&b'+') {
        &field[1..]
    } else {
        field
    };
    let first = hex(*digits.first()?)?;
    let value = if let Some(second) = digits.get(1).and_then(|b| hex(*b)) {
        first * 16 + second
    } else {
        first
    };
    Some(if negative {
        0_u8.wrapping_sub(value)
    } else {
        value
    })
}
fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
const fn ascii_space(byte: u8) -> bool {
    byte == b' ' || (byte >= 9 && byte <= 13)
}
fn digit(byte: u8) -> Result<u8, Error> {
    let digit = BASE32_DIGITS
        .get(usize::from(byte.to_ascii_uppercase()))
        .copied()
        .unwrap_or(INVALID_DIGIT);
    (digit != INVALID_DIGIT)
        .then_some(digit)
        .ok_or(Error::Malformed)
}
fn decode_base32(text: &[u8], output: &mut [u8]) -> Result<(), Error> {
    if text.len() != (output.len() * 8).div_ceil(5) {
        return Err(Error::Malformed);
    }
    let mut bits = 0_u16;
    let mut available = 0_u32;
    let mut position = 0;
    for b in text {
        bits = ((bits & ((1_u16 << available) - 1)) << 5) | u16::from(digit(*b)?);
        available += 5;
        if available >= 8 {
            available -= 8;
            *output.get_mut(position).ok_or(Error::Malformed)? = (bits >> available) as u8;
            position += 1;
        }
    }
    Ok(())
}
pub(crate) fn length(hello: Hello<'_>) -> Result<usize, Error> {
    let mut n = PREFIX.len() + 52 + 1 + 103 + 1 + decimal_len(hello.expiration().as_micros());
    for a in hello.addresses() {
        let body_size = body_len(a.body())?;
        n = n
            .checked_add(a.scheme().len())
            .and_then(|v| v.checked_add(2))
            .and_then(|v| v.checked_add(body_size))
            .ok_or(Error::Overflow)?;
    }
    Ok(n)
}
fn body_len(body: &[u8]) -> Result<usize, Error> {
    let mut pos = 0;
    let mut size = 0_usize;
    while pos < body.len() {
        let byte = body[pos];
        if byte < 128 {
            size = size
                .checked_add(if plain(byte) || byte == b' ' { 1 } else { 3 })
                .ok_or(Error::Overflow)?;
            pos += 1;
        } else {
            let width = match byte {
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                0xf8..=0xfb => 5,
                0xfc..=0xfd => 6,
                _ => return Err(Error::Malformed),
            };
            let end = pos.checked_add(width).ok_or(Error::Overflow)?;
            let group = body.get(pos..end).ok_or(Error::Malformed)?;
            if group.contains(&0) {
                return Err(Error::Malformed);
            }
            size = size.checked_add(width * 3).ok_or(Error::Overflow)?;
            pos = end;
        }
    }
    Ok(size)
}
fn plain(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~')
}
const fn decimal_len(mut value: u64) -> usize {
    let mut n = 1;
    while value >= 10 {
        value /= 10;
        n += 1;
    }
    n
}
struct Writer<'a> {
    output: &'a mut [u8],
    pos: usize,
}
impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        self.output[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }
    fn byte(&mut self, byte: u8) {
        self.output[self.pos] = byte;
        self.pos += 1;
    }
    fn escaped(&mut self, byte: u8) {
        self.byte(b'%');
        self.byte(HEX[usize::from(byte >> 4)]);
        self.byte(HEX[usize::from(byte & 15)]);
    }
    fn base32(&mut self, bytes: &[u8]) {
        let mut bits = 0_u16;
        let mut available = 0_u32;
        for b in bytes {
            bits = ((bits & ((1_u16 << available) - 1)) << 8) | u16::from(*b);
            available += 8;
            while available >= 5 {
                available -= 5;
                self.byte(ALPHABET[usize::from((bits >> available) & 31)]);
            }
        }
        if available != 0 {
            self.byte(ALPHABET[usize::from((bits << (5 - available)) & 31)]);
        }
    }
    fn decimal(&mut self, mut value: u64) {
        let mut digits = [0; 20];
        let mut pos = digits.len();
        loop {
            pos -= 1;
            digits[pos] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        self.put(&digits[pos..]);
    }
    fn body(&mut self, bytes: &[u8]) {
        let mut pos = 0;
        while pos < bytes.len() {
            let byte = bytes[pos];
            if byte < 128 {
                if plain(byte) {
                    self.byte(byte);
                } else if byte == b' ' {
                    self.byte(b'+');
                } else {
                    self.escaped(byte);
                }
                pos += 1;
            } else {
                let width = match byte {
                    0xc0..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf7 => 4,
                    0xf8..=0xfb => 5,
                    _ => 6,
                };
                for b in &bytes[pos..pos + width] {
                    self.escaped(*b);
                }
                pos += width;
            }
        }
    }
}
pub(crate) fn write<'a>(hello: Hello<'_>, output: &'a mut [u8]) -> Result<&'a str, Error> {
    let n = length(hello)?;
    if output.len() < n {
        return Err(Error::Capacity);
    }
    let mut writer = Writer {
        output: &mut output[..n],
        pos: 0,
    };
    writer.put(PREFIX);
    writer.base32(hello.peer().as_bytes());
    writer.byte(b'/');
    writer.base32(hello.signature().as_bytes());
    writer.byte(b'/');
    writer.decimal(hello.expiration().as_micros());
    let mut sep = b'?';
    for address in hello.addresses() {
        writer.byte(sep);
        writer.put(address.scheme());
        writer.byte(b'=');
        writer.body(address.body());
        sep = b'&';
    }
    core::str::from_utf8(&output[..n]).map_err(|_| Error::Malformed)
}

//! Allocation-free GNUnet Crockford Base32 for raw byte strings.
use crate::Error;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Complete unpadded Base32GNS length, checked before any output changes.
pub fn encoded_len(bytes: usize) -> Result<usize, Error> {
    Ok(bytes
        .checked_mul(8)
        .and_then(|n| n.checked_add(4))
        .ok_or(Error::Overflow)?
        / 5)
}
/// Encode raw bytes using canonical uppercase Base32GNS, without a terminator.
/// Insufficient output leaves the whole destination unchanged.
pub fn encode(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let n = encoded_len(input.len())?;
    if output.len() < n {
        return Err(Error::Capacity);
    }
    let (mut bits, mut available, mut pos) = (0u16, 0u32, 0usize);
    for byte in input {
        bits = ((bits & ((1u16 << available) - 1)) << 8) | u16::from(*byte);
        available += 8;
        while available >= 5 {
            available -= 5;
            output[pos] = ALPHABET[usize::from((bits >> available) & 31)];
            pos += 1;
        }
    }
    if available > 0 {
        output[pos] = ALPHABET[usize::from((bits << (5 - available)) & 31)];
    }
    Ok(n)
}
const INVALID_DIGIT: u8 = 32;
const DIGITS: [u8; 256] = {
    let mut digits = [INVALID_DIGIT; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        let byte = ALPHABET[i];
        digits[byte as usize] = i as u8;
        digits[byte.to_ascii_lowercase() as usize] = i as u8;
        i += 1;
    }
    let aliases = [
        (b'O', 0),
        (b'I', 1),
        (b'L', 1),
        (b'U', digits[b'V' as usize]),
    ];
    let mut i = 0;
    while i < aliases.len() {
        let (alias, value) = aliases[i];
        digits[alias as usize] = value;
        digits[alias.to_ascii_lowercase() as usize] = value;
        i += 1;
    }
    digits
};
/// Decode complete unpadded Base32GNS into a caller buffer. The exact encoded
/// length must correspond to whole bytes. Case and O/I/L/U aliases match C;
/// unused low bits of the final symbol are ignored. All digits and capacity are
/// preflighted, so errors preserve the complete output slice.
pub fn decode(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let n = input.len().checked_mul(5).ok_or(Error::Overflow)? / 8;
    if encoded_len(n)? != input.len() {
        return Err(Error::Malformed);
    }
    if output.len() < n {
        return Err(Error::Capacity);
    }
    decode_into(input, &mut output[..n], false)?;
    Ok(n)
}

/// Decode exactly the number of bytes in the destination, accepting GNUnet's
/// ignored low bits. A length or digit error leaves the destination unchanged.
pub fn decode_exact(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    decode_fixed(input, output, false)
}

/// Decode exactly the number of bytes in the destination and require zero
/// unused low bits. Letter case and GNUnet Crockford aliases remain accepted.
pub fn decode_canonical(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    decode_fixed(input, output, true)
}

fn decode_fixed(input: &[u8], output: &mut [u8], canonical: bool) -> Result<usize, Error> {
    if input.len() != encoded_len(output.len())? {
        return Err(Error::Malformed);
    }
    decode_into(input, output, canonical)?;
    Ok(output.len())
}

fn decode_into(input: &[u8], output: &mut [u8], canonical: bool) -> Result<(), Error> {
    if input
        .iter()
        .any(|&byte| DIGITS[usize::from(byte)] == INVALID_DIGIT)
    {
        return Err(Error::Malformed);
    }
    // The checked length relates the two slices. The unused bit count is
    // (input.len() * 5) % 8, expressed without a multiplying overflow.
    if canonical && let Some(&last) = input.last() {
        let unused = (input.len() % 8) * 5 % 8;
        if usize::from(DIGITS[usize::from(last)]) & ((1 << unused) - 1) != 0 {
            return Err(Error::Malformed);
        }
    }
    let (mut bits, mut available, mut pos) = (0u16, 0u32, 0usize);
    for &byte in input {
        bits = ((bits & ((1u16 << available) - 1)) << 5) | u16::from(DIGITS[usize::from(byte)]);
        available += 5;
        if available >= 8 {
            available -= 8;
            output[pos] = (bits >> available) as u8;
            pos += 1;
        }
    }
    Ok(())
}

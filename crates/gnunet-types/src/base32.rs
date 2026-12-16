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
    let mut position = 0;
    encode_chunks(input, |chunk| {
        let end = position + chunk.len();
        output[position..end].copy_from_slice(chunk);
        position = end;
    });
    Ok(n)
}

/// Emit canonical Base32 directly into a caller's sink without allocating.
/// Each chunk contains eight digits except for a possible short final chunk.
pub fn encode_chunks(input: &[u8], mut emit: impl FnMut(&[u8])) {
    let (blocks, tail) = input.as_chunks::<5>();
    for block in blocks {
        emit(&encode_block(block));
    }
    if !tail.is_empty() {
        let mut padded = [0; 5];
        padded[..tail.len()].copy_from_slice(tail);
        emit(&encode_block(&padded)[..(tail.len() * 8).div_ceil(5)]);
    }
}

fn encode_block(&[first, second, third, fourth, fifth]: &[u8; 5]) -> [u8; 8] {
    [
        first >> 3,
        (first << 2) | (second >> 6),
        second >> 1,
        (second << 4) | (third >> 4),
        (third << 1) | (fourth >> 7),
        fourth >> 2,
        (fourth << 3) | (fifth >> 5),
        fifth,
    ]
    .map(|digit| ALPHABET[usize::from(digit & 31)])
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
/// Exact byte count for a complete, unpadded Base32GNS spelling.
///
/// This checks only the length, not the digits. An impossible final group
/// returns [`Error::Malformed`]; an unrepresentable bit count returns
/// [`Error::Overflow`].
pub fn decoded_len(digits: usize) -> Result<usize, Error> {
    let bytes = digits.checked_mul(5).ok_or(Error::Overflow)? / 8;
    if encoded_len(bytes)? != digits {
        return Err(Error::Malformed);
    }
    Ok(bytes)
}

/// Decode complete unpadded Base32GNS into a caller buffer. The exact encoded
/// length must correspond to whole bytes. Case and O/I/L/U aliases match C;
/// unused low bits of the final symbol are ignored. All digits and capacity are
/// preflighted, so errors preserve the complete output slice.
pub fn decode(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let n = decoded_len(input.len())?;
    if output.len() < n {
        return Err(Error::Capacity);
    }
    decode_into(input, &mut output[..n], Decode::Exact)?;
    Ok(n)
}

/// Decode exactly the number of bytes in the destination, accepting GNUnet's
/// ignored low bits. A length or digit error leaves the destination unchanged.
pub fn decode_exact(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    decode_fixed(input, output, Decode::Exact)
}

/// Decode a fixed-size configuration or option value, preserving partial writes.
/// Prefer [`decode_exact`] when the destination must stay unchanged on failure.
///
/// # Errors
/// A length mismatch or invalid digit returns [`Error::Malformed`]. Only the
/// latter writes the complete bytes preceding the bad digit. An unrepresentable
/// encoded length returns [`Error::Overflow`] without writing.
pub fn decode_exact_partial(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    decode_fixed(input, output, Decode::Partial)
}

/// Decode exactly the number of bytes in the destination and require zero
/// unused low bits. Letter case and GNUnet Crockford aliases remain accepted.
pub fn decode_canonical(input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    decode_fixed(input, output, Decode::Canonical)
}

enum Decode {
    Exact,
    Partial,
    Canonical,
}

fn decode_fixed(input: &[u8], output: &mut [u8], mode: Decode) -> Result<usize, Error> {
    if input.len() != encoded_len(output.len())? {
        return Err(Error::Malformed);
    }
    decode_into(input, output, mode)?;
    Ok(output.len())
}

fn decode_into(input: &[u8], output: &mut [u8], mode: Decode) -> Result<(), Error> {
    if let Some(valid) = input
        .iter()
        .position(|&byte| DIGITS[usize::from(byte)] == INVALID_DIGIT)
    {
        if matches!(mode, Decode::Partial) {
            let written = valid / 8 * 5 + valid % 8 * 5 / 8;
            decode_blocks(&input[..valid], &mut output[..written]);
        }
        return Err(Error::Malformed);
    }
    // The checked length relates the two slices. The unused bit count is
    // (input.len() * 5) % 8, expressed without a multiplying overflow.
    if matches!(mode, Decode::Canonical)
        && let Some(&last) = input.last()
    {
        let unused = (input.len() % 8) * 5 % 8;
        if usize::from(DIGITS[usize::from(last)]) & ((1 << unused) - 1) != 0 {
            return Err(Error::Malformed);
        }
    }
    decode_blocks(input, output);
    Ok(())
}

fn decode_blocks(input: &[u8], output: &mut [u8]) {
    let (blocks, tail) = input.as_chunks::<8>();
    let (destinations, rest) = output.as_chunks_mut::<5>();
    for (block, destination) in blocks.iter().zip(destinations) {
        *destination = decode_block(block);
    }
    if !rest.is_empty() {
        let mut padded = [b'0'; 8];
        padded[..tail.len()].copy_from_slice(tail);
        rest.copy_from_slice(&decode_block(&padded)[..rest.len()]);
    }
}

fn decode_block(block: &[u8; 8]) -> [u8; 5] {
    let [first, second, third, fourth, fifth, sixth, seventh, eighth] =
        block.map(|byte| DIGITS[usize::from(byte)]);
    [
        (first << 3) | (second >> 2),
        (second << 6) | (third << 1) | (fourth >> 4),
        (fourth << 4) | (fifth >> 1),
        (fifth << 7) | (sixth << 2) | (seventh >> 3),
        (seventh << 5) | eighth,
    ]
}

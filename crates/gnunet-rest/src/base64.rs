//! RFC 4648 encoding with explicit standard and URL-safe alphabets and padding.
use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
use gnunet_types::Error;
/// Exact encoded byte count, excluding any C terminator.
pub fn encoded_len(n: usize, padded: bool) -> Result<usize, Error> {
    if padded {
        n.checked_add(2)
            .and_then(|n| n.checked_div(3))
            .and_then(|n| n.checked_mul(4))
            .ok_or(Error::Overflow)
    } else {
        n.checked_mul(8)
            .and_then(|n| n.checked_add(5))
            .map(|n| n / 6)
            .ok_or(Error::Overflow)
    }
}
/// Encode in caller memory after whole capacity preflight.
pub fn encode(input: &[u8], out: &mut [u8], url: bool, padded: bool) -> Result<usize, Error> {
    let n = encoded_len(input.len(), padded)?;
    let mut out = out.get_mut(..n).ok_or(Error::Capacity)?;
    const MAX_ALIGNED_INPUT: usize = (usize::MAX / 4 / 3) * 3;
    for chunk in input.chunks(MAX_ALIGNED_INPUT) {
        let written = match (url, padded) {
            (false, false) => Base64Unpadded::encode(chunk, out),
            (false, true) => Base64::encode(chunk, out),
            (true, false) => Base64UrlUnpadded::encode(chunk, out),
            (true, true) => Base64Url::encode(chunk, out),
        }
        .map_err(|_| Error::Capacity)?
        .len();
        out = &mut out[written..];
    }
    Ok(n)
}
/// Validate complete alphabet/padding and compute decoded size before output.
/// Both padded and canonical unpadded inputs are accepted; unused bits must be zero.
pub fn decoded_len(input: &[u8], url: bool) -> Result<usize, Error> {
    let padding = input.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return Err(Error::Malformed);
    }
    let data = input.len() - padding;
    if data % 4 == 1
        || padding != 0 && (!input.len().is_multiple_of(4) || padding != (4 - data % 4) % 4)
    {
        return Err(Error::Malformed);
    }
    for b in &input[..data] {
        digit(*b, url)?;
    }
    let n = data.checked_mul(6).ok_or(Error::Overflow)? / 8;
    let unused = (data * 6) % 8;
    if unused != 0 && data != 0 && digit(input[data - 1], url)? & ((1 << unused) - 1) != 0 {
        return Err(Error::Malformed);
    }
    Ok(n)
}
/// Decode atomically with respect to validation/capacity failures.
pub fn decode(input: &[u8], out: &mut [u8], url: bool) -> Result<usize, Error> {
    let n = decoded_len(input, url)?;
    let out = out.get_mut(..n).ok_or(Error::Capacity)?;
    match (url, input.ends_with(b"=")) {
        (false, false) => Base64Unpadded::decode(input, out),
        (false, true) => Base64::decode(input, out),
        (true, false) => Base64UrlUnpadded::decode(input, out),
        (true, true) => Base64Url::decode(input, out),
    }
    .map_err(|_| Error::Malformed)?;
    Ok(n)
}
fn digit(b: u8, url: bool) -> Result<u8, Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'-' if url => Ok(62),
        b'_' if url => Ok(63),
        b'+' if !url => Ok(62),
        b'/' if !url => Ok(63),
        _ => Err(Error::Malformed),
    }
}

//! Case rules for the names covered by DNSSEC canonical RDATA.

use crate::{Error, Name, Type};
use core::ops::Range;

/// Validate the structure required by DNSSEC canonicalization and check whether
/// it would leave the fully expanded RDATA unchanged. Opaque types retain their
/// original bytes (RFC 3597).
pub fn is_canonical_rdata(kind: u16, data: &[u8]) -> Result<bool, Error> {
    Ok(name_span(kind, data)?.is_none_or(|span| !data[span].iter().any(u8::is_ascii_uppercase)))
}

/// Canonicalize fully expanded RDATA into bounded caller storage. DNS packet
/// decompression must precede this call; compressed names are refused.
/// Unknown types retain RFC 3597 opaque bytes. Scratch may change on failure.
pub fn canonical_rdata(kind: u16, input: &[u8], output: &mut [u8]) -> Result<usize, Error> {
    let output = output.get_mut(..input.len()).ok_or(Error::Capacity)?;
    let span = name_span(kind, input)?;
    output.copy_from_slice(input);
    if let Some(span) = span {
        output[span].make_ascii_lowercase();
    }
    Ok(input.len())
}

/// Canonicalize fully expanded RDATA in place. Wire types whose specifications
/// prohibit name compression must carry complete names. Newly specified names
/// such as SVCB/HTTPS TargetName retain their original case (RFC 3597).
pub fn canonicalize_rdata(kind: u16, data: &mut [u8]) -> Result<(), Error> {
    if let Some(span) = name_span(kind, data)? {
        data[span].make_ascii_lowercase();
    }
    Ok(())
}

pub(super) fn name_end(input: &[u8], start: usize) -> Result<usize, Error> {
    let (name, _) = Name::uncompressed_prefix(input.get(start..).ok_or(Error::Truncated)?)?;
    Ok(start + name.wire_len())
}

// When a type folds two names, they are adjacent on the wire. Validated label
// lengths are at most 63, so folding the span changes only ASCII label bytes.
fn name_span(kind: u16, data: &[u8]) -> Result<Option<Range<usize>>, Error> {
    if data.len() > u16::MAX as usize {
        return Err(Error::Capacity);
    }
    let (start, count, trailing_bytes) = match Type(kind) {
        Type::NS | Type::CNAME | Type::PTR | Type::DNAME | Type(3 | 4 | 7 | 8 | 9) => {
            (0, 1, Some(0))
        }
        Type::SOA => (0, 2, Some(20)),
        Type::RP | Type(14) => (0, 2, Some(0)),
        Type::MX | Type::AFSDB | Type::KX | Type(21) => (2, 1, Some(0)),
        Type(26) => (2, 2, Some(0)),
        Type::SRV => (6, 1, Some(0)),
        Type::SIG | Type::RRSIG => (18, 1, None),
        Type(30) => (0, 1, None), // NXT
        Type::NAPTR => {
            let mut at = 4;
            for _ in 0..3 {
                let n = usize::from(*data.get(at).ok_or(Error::Truncated)?);
                at = at.checked_add(1 + n).ok_or(Error::Overflow)?;
                if at > data.len() {
                    return Err(Error::Truncated);
                }
            }
            (at, 1, Some(0))
        }
        Type(38) => {
            let prefix = usize::from(*data.first().ok_or(Error::Truncated)?);
            if prefix > 128 {
                return Err(Error::Malformed);
            }
            let at = 1 + (128 - prefix).div_ceil(8);
            if prefix == 0 {
                if data.len() != 17 {
                    return Err(Error::Malformed);
                }
                return Ok(None);
            }
            (at, 1, None)
        }
        // RFC 6840 corrects RFC 4034: NSEC Next Domain Name retains its case.
        Type::NSEC => {
            name_end(data, 0)?;
            return Ok(None);
        }
        Type(64 | 65) => {
            crate::svcb::validate_structure(data)?;
            return Ok(None);
        }
        _ => return Ok(None),
    };
    let mut end = start;
    for _ in 0..count {
        end = name_end(data, end)?;
    }
    if trailing_bytes.is_some_and(|bytes| end.checked_add(bytes) != Some(data.len())) {
        return Err(Error::Malformed);
    }
    Ok(Some(start..end))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_inspection_folds_only_the_names_in_soa() -> Result<(), Error> {
        let mut soa = [b'Z'; 26];
        soa[..6].copy_from_slice(b"\x01N\0\x01M\0");
        assert!(!is_canonical_rdata(Type::SOA.0, &soa)?);
        let mut output = [0; 26];
        canonical_rdata(Type::SOA.0, &soa, &mut output)?;
        assert_eq!(&output[..6], b"\x01n\0\x01m\0");
        assert_eq!(&output[6..], &soa[6..]);
        assert!(is_canonical_rdata(Type::SOA.0, &output)?);
        assert_eq!(
            is_canonical_rdata(Type::SOA.0, &soa[..25]),
            Err(Error::Malformed)
        );
        Ok(())
    }

    #[test]
    fn preserved_case_still_validates_structured_names() -> Result<(), Error> {
        assert!(is_canonical_rdata(Type::TXT.0, b"\x01A")?);
        assert!(is_canonical_rdata(Type::NSEC.0, b"\x01A\0")?);
        assert!(is_canonical_rdata(Type::NSEC.0, b"\xc0\x00").is_err());
        assert!(is_canonical_rdata(Type::CNAME.0, b"\xc0\x00").is_err());
        Ok(())
    }
}

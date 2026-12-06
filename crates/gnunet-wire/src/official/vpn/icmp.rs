//! ICMP translation as represented by the official VPN/EXIT peer protocol.
//! The peer codec omits the original quote for the supported error classes.
use super::Family;
use gnunet_types::Error;

/// Pinned VPN/EXIT error classes whose wire quote is intentionally omitted.
#[must_use]
pub const fn icmp_error(family: Family, kind: u8) -> bool {
    match family {
        Family::V4 => matches!(kind, 3 | 4 | 11),
        Family::V6 => matches!(kind, 1..=4),
    }
}
/// Translate the exact supported C ICMP family/type contract. Header code/rest
/// remain opaque original fields, matching the wire behavior. Unsupported C
/// cross-family error types are refused, never presented as successful routing.
pub fn translate_icmp_header(from: Family, to: Family, mut h: [u8; 8]) -> Result<[u8; 8], Error> {
    let kind = match from {
        Family::V4 => match h[0] {
            0 | 8 | 3 | 4 | 11 => h[0],
            _ => return Err(Error::Unsupported),
        },
        Family::V6 => match h[0] {
            1 | 2 | 3 | 4 | 128 | 129 => h[0],
            _ => return Err(Error::Unsupported),
        },
    };
    if from != to {
        h[0] = match (from, kind) {
            (Family::V4, 0) => 129,
            (Family::V4, 8) => 128,
            (Family::V4, 3) => 1,
            (Family::V4, 11) => 3,
            (Family::V6, 129) => 0,
            (Family::V6, 128) => 8,
            (Family::V6, 1) => 3,
            (Family::V6, 3) => 11,
            _ => return Err(Error::Unsupported),
        }
    }
    h[2..4].fill(0);
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_echo_and_refuses_unsupported_cross_family_errors() -> Result<(), Error> {
        let echo = [128, 0, 0x12, 0x34, 0, 42, 0, 1];
        let translated = translate_icmp_header(Family::V6, Family::V4, echo)?;
        assert_eq!(translated, [8, 0, 0, 0, 0, 42, 0, 1]);
        assert_eq!(
            translate_icmp_header(Family::V4, Family::V6, translated)?,
            [128, 0, 0, 0, 0, 42, 0, 1]
        );
        assert_eq!(
            translate_icmp_header(Family::V6, Family::V4, [2, 0, 0, 0, 0, 0, 5, 0]),
            Err(Error::Unsupported)
        );
        assert_eq!(
            translate_icmp_header(Family::V4, Family::V6, [4, 0, 0, 0, 0, 0, 0, 0]),
            Err(Error::Unsupported)
        );
        Ok(())
    }
}

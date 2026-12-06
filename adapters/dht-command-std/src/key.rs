//! Decode the text accepted by GNUNET_CRYPTO_hash_from_string.
use unicode_normalization::UnicodeNormalization;

type Hash = [u8; 64];
const DIGITS: usize = (size_of::<Hash>() * 8).div_ceil(5);

pub(super) fn parse(text: &[u8]) -> Option<Hash> {
    // Each input scalar contributes at least one digit and takes at most four
    // UTF-8 bytes. Bound normalization even for an invalid run of combining marks.
    if text.len() > DIGITS * 4 {
        return None;
    }
    let mut normalized = [0; DIGITS];
    let digits: &[u8; DIGITS] = if text.is_ascii() {
        text.try_into().ok()?
    } else {
        // The official hash helper applies uppercase and NFD before Base32.
        // Ordinary text keys never take this path when GET/PUT hash their input.
        let mut chars = str::from_utf8(text)
            .ok()?
            .chars()
            .flat_map(char::to_uppercase)
            .nfd();
        for slot in &mut normalized {
            *slot = u8::try_from(chars.next()?).ok()?;
        }
        if chars.next().is_some() {
            return None;
        }
        &normalized
    };
    let mut key = [0; size_of::<Hash>()];
    gnunet_types::base32::decode(digits, &mut key).ok()?;
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_keys_use_normalized_width_but_retain_crockford_aliases() {
        for (user, ascii) in [("K", "K"), ("ſ", "S"), ("ß", "SS"), ("ı", "I")] {
            let suffix = "0".repeat(DIGITS - ascii.len());
            let canonical = parse(format!("{ascii}{suffix}").as_bytes());
            assert!(canonical.is_some());
            assert_eq!(parse(format!("{user}{suffix}").as_bytes()), canonical);
        }
        assert!(parse(format!("é{}", "0".repeat(DIGITS - 1)).as_bytes()).is_none());
        assert!(parse(&[0xff; DIGITS]).is_none());
    }
}

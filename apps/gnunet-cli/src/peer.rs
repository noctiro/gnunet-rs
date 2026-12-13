//! Shared official GNUnet peer-identity text conversion at the CLI boundary.
#[cfg(any(
    feature = "cadet",
    feature = "peerstore",
    all(feature = "transport", any(unix, windows)),
    feature = "vpn"
))]
use std::{error::Error, ffi::OsStr};

#[cfg(any(
    feature = "cadet",
    feature = "peerstore",
    all(feature = "transport", any(unix, windows)),
    feature = "vpn"
))]
pub(super) fn parse(value: &OsStr) -> Result<[u8; 32], Box<dyn Error>> {
    let text = value
        .to_str()
        .ok_or("peer identity must be ASCII")?
        .as_bytes();
    let mut peer = [0; 32];
    if text.len() == 64 {
        base16ct::mixed::decode(text, &mut peer).map_err(|_| "invalid hex peer identity")?;
    } else if text.len() == 52 {
        gnunet::types::base32::decode_exact(text, &mut peer)
            .map_err(|_| "invalid GNUnet peer identity")?;
    } else {
        return Err("expected a 52-character GNUnet peer identity or 64 hex digits".into());
    }
    Ok(peer)
}

#[cfg(any(
    feature = "cadet",
    feature = "did",
    feature = "identity",
    feature = "namestore",
    feature = "peerstore",
    feature = "reclaim",
    feature = "regex"
))]
pub(super) use base16ct::lower::encode_string as hexadecimal;

#[cfg(all(test, feature = "vpn"))]
mod tests {
    use super::*;

    #[test]
    fn cli_and_vpn_accept_the_same_peer_spellings() -> Result<(), Box<dyn Error>> {
        let expected = std::array::from_fn(|index| index as u8);
        for text in [
            "000G40R40M30E209185GR38E1W8124GK2GAHC5RR34D1P70X3RFG",
            "oooG4oR4om3oE209i85GR38ElW8124GK2GAHC5RR34D1P70X3RFZ",
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000102030405060708090A0b0C0d0E0f101112131415161718191A1b1C1d1E1f",
        ] {
            assert_eq!(parse(OsStr::new(text))?, expected);
            assert_eq!(gnunet::vpn::parse_peer_identity(text)?, expected);
        }
        for text in [
            "short",
            "+00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "000G40R40M30E209185GR38E1W8124GK2GAHC5RR34D1P70X3RF!",
        ] {
            assert!(parse(OsStr::new(text)).is_err());
            assert_eq!(
                gnunet::vpn::parse_peer_identity(text),
                Err(gnunet::types::Error::InvalidInput)
            );
        }
        Ok(())
    }
}

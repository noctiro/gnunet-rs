//! Contracts shared by GNUnet Base32 callers.
use gnunet_types::{Error, base32};

#[test]
fn gnunet_aliases_and_typed_padding_rules() -> Result<(), Error> {
    let mut bytes = [0x55; 2];
    assert_eq!(base32::decode(b"uO", &mut bytes)?, 1);
    assert_eq!(bytes, [216, 0x55]);

    assert_eq!(base32::decode_exact(b"0F", &mut bytes[..1])?, 1);
    assert_eq!(bytes, [3, 0x55]);
    assert_eq!(
        base32::decode_canonical(b"0F", &mut bytes[..1]),
        Err(Error::Malformed)
    );
    assert_eq!(bytes, [3, 0x55]);
    assert_eq!(base32::decode_canonical(b"oc", &mut bytes[..1])?, 1);

    assert_eq!(base32::decode(b"000!", &mut bytes), Err(Error::Malformed));
    assert_eq!(bytes, [3, 0x55]);

    let mut digits = [b'!'; 3];
    assert_eq!(base32::encode(&bytes[..1], &mut digits)?, 2);
    assert_eq!(&digits, b"0C!");
    Ok(())
}

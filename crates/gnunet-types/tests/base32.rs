//! Contracts shared by GNUnet Base32 callers.
use gnunet_types::{Error, base32};

#[test]
fn complete_groups_and_every_tail_preserve_unused_capacity() -> Result<(), Error> {
    let raw = [0xff, 0x01, 0x39, 0xfe, 0xac, 0x5a, 0xc7, 0xde, 0x39, 0x88];
    for (size, text) in [
        "",
        "ZW",
        "ZW0G",
        "ZW0KJ",
        "ZW0KKZG",
        "ZW0KKZNC",
        "ZW0KKZNCB8",
        "ZW0KKZNCBB3G",
        "ZW0KKZNCBB3XW",
        "ZW0KKZNCBB3XWE8",
        "ZW0KKZNCBB3XWEC8",
    ]
    .into_iter()
    .enumerate()
    {
        let mut encoded = [b'!'; 17];
        assert_eq!(base32::encode(&raw[..size], &mut encoded)?, text.len());
        assert_eq!(&encoded[..text.len()], text.as_bytes());
        assert!(encoded[text.len()..].iter().all(|&byte| byte == b'!'));
        let mut decoded = [0x55; 11];
        assert_eq!(base32::decode(text.as_bytes(), &mut decoded)?, size);
        assert_eq!(&decoded[..size], &raw[..size]);
        assert!(decoded[size..].iter().all(|&byte| byte == 0x55));
        assert_eq!(
            base32::decode_canonical(text.as_bytes(), &mut decoded[..size])?,
            size
        );
    }
    Ok(())
}

#[test]
fn decoded_lengths_admit_only_whole_byte_groups() -> Result<(), Error> {
    for size in 0..=4096 {
        let width = base32::encoded_len(size)?;
        assert_eq!(base32::decoded_len(width)?, size);
    }
    for digits in [1, 3, 6, 9, 11, 14] {
        assert_eq!(base32::decoded_len(digits), Err(Error::Malformed));
    }
    assert_eq!(base32::decoded_len(usize::MAX), Err(Error::Overflow));
    Ok(())
}

#[test]
fn chunks_append_without_emitting_padding_or_an_empty_tail() {
    let mut output = b"prefix:".to_vec();
    let mut sizes = Vec::new();
    for input in [b"".as_slice(), b"hello", b"hello!"] {
        base32::encode_chunks(input, |chunk| {
            sizes.push(chunk.len());
            output.extend_from_slice(chunk);
        });
    }
    assert_eq!(sizes, [8, 8, 2]);
    assert_eq!(output, b"prefix:D1JPRV3FD1JPRV3F44");
}

#[test]
fn rejected_groups_leave_the_entire_destination_unchanged() {
    let mut output = [0x55; 9];
    for length in [9, 11, 14] {
        assert_eq!(
            base32::decode(&[b'0'; 14][..length], &mut output),
            Err(Error::Malformed)
        );
    }
    let valid = *b"ZW0KKZNCBB3XWE8";
    for position in 0..valid.len() {
        let mut invalid = valid;
        invalid[position] = 0xff;
        assert_eq!(
            base32::decode_exact(&invalid, &mut output),
            Err(Error::Malformed)
        );
        assert_eq!(output, [0x55; 9]);
    }
    assert_eq!(
        base32::decode_canonical(b"ZW0KKZNCBB3XWE9", &mut output),
        Err(Error::Malformed)
    );
    assert_eq!(
        base32::decode(&valid, &mut output[..8]),
        Err(Error::Capacity)
    );
    assert_eq!(base32::encode(&[1; 6], &mut output), Err(Error::Capacity));
    assert_eq!(output, [0x55; 9]);
}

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

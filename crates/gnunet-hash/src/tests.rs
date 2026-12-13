use super::*;
use gnunet_types::Error;

#[test]
fn crc32_preserves_the_stream_across_parts() {
    assert_eq!(crc32_parts(&[]), 0);
    assert_eq!(crc32_n(b"123456789"), 0xcbf4_3926);
    for split in 0..=9 {
        let (first, last) = b"123456789".split_at(split);
        assert_eq!(crc32_parts(&[first, b"", last]), 0xcbf4_3926);
    }
    let input = core::array::from_fn::<_, 256, _>(|index| index as u8);
    assert_eq!(crc32_n(&input), 0x2905_8c73);
    for split in 0..=input.len() {
        let (first, last) = input.split_at(split);
        assert_eq!(crc32_parts(&[first, b"", last]), 0x2905_8c73);
    }
}

pub(super) fn hex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    let (pairs, tail) = text.as_bytes().as_chunks::<2>();
    if !tail.is_empty() || pairs.len() != N {
        return Err(Error::InvalidInput);
    }
    let mut result = [0; N];
    for (out, pair) in result.iter_mut().zip(pairs) {
        let digits = core::str::from_utf8(pair).map_err(|_| Error::InvalidInput)?;
        *out = u8::from_str_radix(digits, 16).map_err(|_| Error::InvalidInput)?;
    }
    Ok(result)
}
#[test]
fn published_incremental_sha256_vectors() -> Result<(), Error> {
    assert_eq!(
        Hash256State::new().finish(),
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")?
    );
    let mut hash = Hash256State::new();
    hash.update(b"a");
    let mut checkpoint = hash.clone();
    hash.update(b"bc");
    checkpoint.update(b"b");
    checkpoint.update(b"c");
    let expected = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?;
    assert_eq!(hash.finish(), expected);
    assert_eq!(checkpoint.finish(), expected);
    Ok(())
}
#[test]
fn published_hash_and_hkdf_vectors() -> Result<(), Error> {
    assert_eq!(
        hash256(b"abc"),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")?
    );
    assert_eq!(
        hash512(b"abc"),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )?
    );
    let salt = hex::<13>("000102030405060708090a0b0c")?;
    let info = hex::<10>("f0f1f2f3f4f5f6f7f8f9")?;
    let mut output = [0; 42];
    hkdf256(&salt, &[0x0b; 22], &info, &mut output)?;
    assert_eq!(
        output,
        hex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )?
    );
    Ok(())
}

#[test]
fn standard_hash_parts_and_hkdf_failure_have_no_private_framing() -> Result<(), Error> {
    assert_eq!(hash256_parts(&[b"a", b"", b"bc"]), hash256(b"abc"));
    assert_eq!(hash512_parts(&[b"ab", b"c"]), hash512(b"abc"));
    let mut hash = Hash512State::new();
    hash.update(b"a");
    let mut checkpoint = hash.clone();
    hash.update(b"bc");
    checkpoint.update(b"b");
    checkpoint.update(b"c");
    assert_eq!(hash.finish(), hash512(b"abc"));
    assert_eq!(checkpoint.finish(), hash512(b"abc"));
    assert_eq!(Hash512State::new().finish(), hash512(b""));
    let mut oversized = [0xa5; 255 * 32 + 1];
    assert_eq!(
        hkdf256(b"salt", b"input", b"info", &mut oversized),
        Err(Error::InvalidInput)
    );
    assert_eq!(oversized, [0; 255 * 32 + 1]);
    Ok(())
}

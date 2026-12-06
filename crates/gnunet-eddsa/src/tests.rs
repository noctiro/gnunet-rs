use super::*;
use sha2::{Digest, Sha512};

#[test]
fn rfc8032_seed_public_and_unprehashed_ed25519_vector() {
    // RFC 8032 §7.1, TEST 1: Ed25519 over the empty message.
    const SEED: [u8; 32] = [
        0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c,
        0xc4, 0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae,
        0x7f, 0x60,
    ];
    const PUBLIC: [u8; 32] = [
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07,
        0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07,
        0x51, 0x1a,
    ];
    const SIGNATURE: [u8; 64] = [
        0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82,
        0x8a, 0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49,
        0x01, 0x55, 0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c,
        0xf9, 0xb4, 0x6b, 0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43,
        0x8e, 0x7a, 0x10, 0x0b,
    ];
    let key = EddsaPrivateKey::from_seed(SEED);
    assert_eq!(key.public_key().as_bytes(), &PUBLIC);
    assert_eq!(key.sign_raw(b"").as_bytes(), &SIGNATURE);
}

#[test]
fn openssl_signature_covers_the_complete_official_region() -> Result<(), Error> {
    let key = EddsaPrivateKey::from_seed(core::array::from_fn(|i| i as u8));
    let region = include_bytes!("../tests/fixtures/peer-purpose.bin");
    let signature =
        EddsaSignature::from_bytes(*include_bytes!("../tests/fixtures/peer-purpose.sig"));
    assert_eq!(
        key.public_key().as_bytes(),
        include_bytes!("../tests/fixtures/peer-public.bin")
    );
    assert_eq!(key.sign(7, region)?, signature);
    key.public_key().verify(7, region, &signature)?;
    assert_eq!(key.sign(8, region), Err(Error::Authentication));
    assert_eq!(
        key.public_key().verify(8, region, &signature),
        Err(Error::Authentication)
    );
    let mut tampered = *region;
    tampered[8] ^= 1;
    assert_eq!(
        key.public_key().verify(7, &tampered, &signature),
        Err(Error::Authentication)
    );
    let prehashed = key.sign_raw(&Sha512::digest(region));
    assert_eq!(
        key.public_key().verify(7, region, &prehashed),
        Err(Error::Authentication)
    );
    Ok(())
}

#[test]
fn prefixes_exact_size_and_noncanonical_signatures_are_rejected() -> Result<(), Error> {
    let key = EddsaPrivateKey::from_seed([1; 32]);
    let region = include_bytes!("../tests/fixtures/peer-purpose.bin");
    let signature = key.sign(7, region)?;
    for size in 0..SIGNATURE_PURPOSE_LEN {
        assert_eq!(key.sign(7, &region[..size]), Err(Error::Truncated));
        assert_eq!(
            key.public_key().verify(7, &region[..size], &signature),
            Err(Error::Truncated)
        );
    }
    for size in [
        0,
        7,
        8,
        region.len() - 1,
        region.len() + 1,
        u32::MAX as usize,
    ] {
        let mut changed = *region;
        changed[..4].copy_from_slice(&(size as u32).to_be_bytes());
        assert_eq!(key.sign(7, &changed), Err(Error::InvalidInput));
        assert_eq!(
            key.public_key().verify(7, &changed, &signature),
            Err(Error::InvalidInput)
        );
    }
    assert_eq!(
        key.sign(7, &region[..region.len() - 1]),
        Err(Error::InvalidInput)
    );
    let mut noncanonical = *signature.as_bytes();
    noncanonical[63] |= 0x80;
    assert_eq!(
        key.public_key()
            .verify(7, region, &EddsaSignature::from_bytes(noncanonical)),
        Err(Error::Authentication)
    );
    for public in [[0; 32], [0xff; 32]] {
        assert_eq!(
            EddsaPublicKey::from_bytes(public).verify(7, region, &signature),
            Err(Error::Authentication)
        );
    }
    Ok(())
}

#[test]
fn identity_validation_distinguishes_encoding_from_prime_order() -> Result<(), Error> {
    EddsaPrivateKey::from_seed([1; 32])
        .public_key()
        .validate_peer()?;

    // Both y = 1 and y = p + 1 represent the identity modulo p = 2^255 - 19.
    let mut identity = [0; 32];
    identity[0] = 1;
    let encoded = EddsaPublicKey::from_bytes(identity);
    assert!(encoded.verifying_key().is_ok());
    assert_eq!(encoded.validate_peer(), Err(Error::Authentication));

    let mut alias = [0xff; 32];
    alias[0] = 0xee;
    alias[31] = 0x7f;
    assert!(EddsaPublicKey::from_bytes(alias).verifying_key().is_err());
    Ok(())
}

#[test]
fn header_only_region_is_valid_and_entropy_failures_erase_partial_seed() -> Result<(), Error> {
    struct Source(bool);
    impl Entropy for Source {
        fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
            output.fill(0xa5);
            if self.0 { Ok(()) } else { Err(Error::Io) }
        }
    }
    let mut seed = [0x12; 32];
    assert_eq!(
        fill_seed(&mut Source(false), &mut seed),
        Err(Error::Entropy)
    );
    assert_eq!(seed, [0; 32]);
    assert!(matches!(
        EddsaPrivateKey::generate(&mut Source(false)),
        Err(Error::Entropy)
    ));
    let key = EddsaPrivateKey::generate(&mut Source(true))?;
    assert_eq!(
        key.public_key(),
        EddsaPrivateKey::from_seed([0xa5; 32]).public_key()
    );
    let mut region = [0; SIGNATURE_PURPOSE_LEN];
    SignaturePurpose::new(0xffff_ffff, 0)?.encode(&mut region)?;
    let signature = key.sign(0xffff_ffff, &region)?;
    key.public_key().verify(0xffff_ffff, &region, &signature)?;
    Ok(())
}

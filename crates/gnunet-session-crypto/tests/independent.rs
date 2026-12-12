//! Independent public-API audit witnesses; generated expected HKDF/HMAC with Python stdlib.
#![cfg(any(feature = "kdf", feature = "aead"))]
#[cfg(feature = "aead")]
use gnunet_session_crypto::aead;
#[cfg(feature = "exchange")]
use gnunet_session_crypto::exchange::{EcdhePublic, EcdheSecret, kem_decapsulate, kem_encapsulate};
#[cfg(feature = "kdf")]
use gnunet_session_crypto::hkdf_extract;
#[cfg(feature = "cake")]
use gnunet_session_crypto::{Prk, session};
use gnunet_types::Error;

#[cfg(feature = "elligator")]
#[test]
fn elligator_inverse_recovers_both_residue_branches() -> Result<(), Error> {
    use gnunet_session_crypto::elligator::{Representative, decode, encode};

    let mut first = [0x55; 32];
    first[..3].copy_from_slice(&[0x9c, 0xdb, 0x52]);
    let second = [
        0xb3, 0x49, 0x32, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38,
        0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38, 0x8e, 0xe3, 0x38,
        0x8e, 0x63,
    ];
    for (low_byte, expected, high) in [(1, first, true), (2, second, false)] {
        let mut bytes = [0; 32];
        bytes[0] = low_byte;
        let representative = Representative::from_bytes(bytes);
        let decoded = decode(representative);
        assert_eq!(decoded.public.as_bytes(), &expected);
        assert_eq!(decoded.high_y, high);
        assert_eq!(encode(decoded.public, u8::from(high))?, representative);
    }
    Ok(())
}

#[cfg(feature = "kdf")]
#[test]
fn rfc5869_segments_and_output_refusal() -> Result<(), Error> {
    let ikm = [11u8; 22];
    let salt = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let info = [240, 241, 242, 243, 244, 245, 246, 247, 248, 249];
    let prk = hkdf_extract(&salt, &[&ikm[..0], &ikm[..5], &ikm[5..]]);
    let mut output = [0; 42];
    prk.expand(&[&info[..3], &[], &info[3..]], &mut output)?;
    assert_eq!(
        output,
        [
            60, 178, 95, 37, 250, 172, 213, 122, 144, 67, 79, 100, 208, 54, 47, 42, 45, 45, 10,
            144, 207, 26, 90, 76, 93, 176, 45, 86, 236, 196, 197, 191, 52, 0, 114, 8, 213, 184,
            135, 24, 88, 101
        ]
    );
    let mut excessive = [0xa5; 8161];
    assert_eq!(prk.expand(&[], &mut excessive), Err(Error::InvalidInput));
    assert_eq!(excessive, [0; 8161]);
    Ok(())
}
#[cfg(feature = "exchange")]
#[test]
fn rfc7748_raw_and_hashed_dh_remain_distinct_and_mask_public_high_bit() -> Result<(), Error> {
    let secret = EcdheSecret::from_bytes([
        119, 7, 109, 10, 115, 24, 165, 125, 60, 22, 193, 114, 81, 178, 102, 69, 223, 76, 47, 135,
        235, 192, 153, 42, 177, 119, 251, 165, 29, 185, 44, 42,
    ]);
    let pk = EcdhePublic::from_bytes([
        222, 158, 219, 125, 123, 125, 193, 180, 211, 91, 97, 194, 236, 228, 53, 55, 63, 131, 67,
        200, 91, 120, 103, 77, 173, 252, 126, 20, 111, 136, 43, 79,
    ]);
    assert_eq!(
        *secret.public_key().as_bytes(),
        [
            133, 32, 240, 9, 137, 48, 167, 84, 116, 139, 125, 220, 180, 62, 247, 90, 13, 191, 58,
            13, 38, 56, 26, 244, 235, 164, 169, 142, 170, 155, 78, 106
        ]
    );
    let mut raw = [0; 32];
    secret
        .exchange_raw(pk)?
        .extract(&[])
        .expand(&[b"independent audit"], &mut raw)?;
    assert_eq!(
        raw,
        [
            180, 255, 153, 107, 145, 52, 8, 185, 115, 23, 238, 139, 21, 216, 133, 173, 59, 78, 213,
            161, 21, 129, 234, 224, 64, 34, 115, 248, 22, 187, 184, 244
        ]
    );
    let mut hashed = [0; 32];
    secret
        .exchange_hashed(pk)?
        .extract(&[])
        .expand(&[b"independent audit"], &mut hashed)?;
    assert_eq!(
        hashed,
        [
            212, 57, 23, 89, 247, 190, 15, 14, 39, 26, 230, 187, 191, 1, 223, 221, 53, 217, 235,
            75, 7, 113, 99, 84, 188, 214, 217, 166, 244, 255, 132, 210
        ]
    );
    assert_ne!(raw, hashed);
    let mut alias = *pk.as_bytes();
    alias[31] ^= 128;
    let mut out = [0; 32];
    secret
        .exchange_raw(EcdhePublic::from_bytes(alias))?
        .extract(&[])
        .expand(&[b"independent audit"], &mut out)?;
    assert_eq!(out, raw);
    assert!(matches!(
        secret.exchange_raw(EcdhePublic::from_bytes([0; 32])),
        Err(Error::Authentication)
    ));
    Ok(())
}
#[cfg(feature = "exchange")]
#[test]
fn rfc9180_dhkem_0020_context_and_clamped_derive() -> Result<(), Error> {
    let ephemeral = EcdheSecret::derive_hpke(&[
        144, 154, 155, 53, 211, 220, 71, 19, 165, 231, 42, 77, 162, 116, 181, 93, 61, 56, 33, 163,
        126, 93, 9, 158, 116, 166, 71, 219, 88, 58, 144, 75,
    ])?;
    let recipient = EcdheSecret::from_bytes([
        128, 87, 153, 30, 239, 143, 31, 26, 241, 143, 74, 148, 145, 209, 106, 28, 227, 51, 246,
        149, 212, 219, 142, 56, 218, 117, 151, 92, 68, 120, 224, 251,
    ]);
    assert_eq!(
        *ephemeral.public_key().as_bytes(),
        [
            26, 250, 8, 211, 222, 192, 71, 166, 67, 136, 81, 99, 241, 24, 4, 118, 250, 125, 219,
            84, 198, 168, 2, 158, 163, 63, 149, 121, 107, 242, 172, 74
        ]
    );
    let (enc, ss) = kem_encapsulate(recipient.public_key(), &ephemeral)?;
    assert_eq!(enc, ephemeral.public_key());
    let mut actual = [0; 32];
    ss.expand(&[b"independent audit"], &mut actual)?;
    assert_eq!(
        actual,
        [
            32, 50, 66, 139, 9, 215, 226, 140, 74, 108, 235, 125, 9, 144, 143, 106, 129, 21, 175,
            96, 82, 3, 2, 122, 102, 247, 185, 254, 6, 119, 184, 73
        ]
    );
    let mut decoded = [0; 32];
    kem_decapsulate(&recipient, enc)?.expand(&[b"independent audit"], &mut decoded)?;
    assert_eq!(actual, decoded);
    let mut encoded = [0xa5; 40];
    assert_eq!(enc.encode_hpke(&mut encoded)?, 36);
    assert_eq!(&encoded[..4], &[0; 4]);
    assert_eq!(&encoded[4..36], enc.as_bytes());
    assert_eq!(&encoded[36..], &[0xa5; 4]);
    Ok(())
}
#[cfg(feature = "aead")]
#[test]
fn rfc9180_chacha_aead_primitive_sequences_and_each_authentication_domain() -> Result<(), Error> {
    let key = [
        173, 39, 68, 222, 142, 23, 244, 235, 186, 87, 91, 63, 95, 90, 143, 161, 246, 156, 42, 7,
        246, 231, 80, 11, 198, 12, 166, 227, 227, 236, 28, 145,
    ];
    let base = [92, 77, 152, 21, 6, 97, 184, 72, 133, 59, 84, 127];
    let plaintext = [
        66, 101, 97, 117, 116, 121, 32, 105, 115, 32, 116, 114, 117, 116, 104, 44, 32, 116, 114,
        117, 116, 104, 32, 98, 101, 97, 117, 116, 121,
    ];
    for (seq, expected) in [
        (
            0u64,
            [
                28, 82, 80, 216, 3, 78, 194, 183, 132, 186, 44, 253, 105, 219, 219, 138, 244, 6,
                207, 227, 255, 147, 142, 19, 31, 13, 239, 140, 139, 96, 180, 219, 33, 153, 60, 98,
                206, 129, 136, 61, 45, 209, 181, 26, 40,
            ],
        ),
        (
            1u64,
            [
                107, 83, 192, 81, 228, 25, 156, 81, 141, 231, 149, 148, 225, 196, 171, 24, 185,
                111, 8, 21, 73, 212, 92, 224, 21, 190, 0, 32, 144, 187, 17, 158, 133, 40, 83, 55,
                204, 149, 186, 95, 89, 153, 45, 201, 140,
            ],
        ),
        (
            255u64,
            [
                24, 171, 147, 157, 99, 221, 236, 159, 106, 194, 182, 13, 97, 211, 106, 115, 117,
                210, 7, 12, 155, 104, 56, 97, 17, 7, 87, 6, 44, 82, 184, 136, 10, 95, 107, 57, 54,
                218, 156, 214, 194, 62, 242, 169, 92,
            ],
        ),
    ] {
        let mut nonce = base;
        for (dst, b) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *dst ^= b;
        }
        let aad = format!("Count-{seq}").into_bytes();
        let mut ct = plaintext;
        let tag = aead::chacha20poly1305_seal(&key, &nonce, &aad, &mut ct)?;
        assert_eq!(&ct[..], &expected[..plaintext.len()]);
        assert_eq!(&tag[..], &expected[plaintext.len()..]);
        for domain in 0..4 {
            let mut bad_nonce = nonce;
            let mut bad_aad = aad.clone();
            let mut bad_ct = ct;
            let mut bad_tag = tag;
            match domain {
                0 => bad_nonce[0] ^= 1,
                1 => bad_aad[0] ^= 1,
                2 => bad_ct[0] ^= 1,
                _ => bad_tag[0] ^= 1,
            };
            assert_eq!(
                aead::chacha20poly1305_open(&key, &bad_nonce, &bad_aad, &mut bad_ct, &bad_tag),
                Err(Error::Authentication)
            );
            assert!(bad_ct.iter().all(|byte| *byte == 0));
        }
        aead::chacha20poly1305_open(&key, &nonce, &aad, &mut ct, &tag)?;
        assert_eq!(ct, plaintext);
    }
    Ok(())
}
#[cfg(feature = "cake")]
#[test]
fn cake_all_stage_labels_finished_and_nonce_xor_match_independent_hmac() -> Result<(), Error> {
    let transcript = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
        48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ];
    let (es, ets) = session::early(&Prk::from_bytes([1; 32]), &transcript)?;
    let hs = session::handshake(&es, &Prk::from_bytes([2; 32]))?;
    let ihts = session::handshake_traffic(&hs, &transcript, session::Role::Initiator)?;
    let rhts = session::handshake_traffic(&hs, &transcript, session::Role::Responder)?;
    let ms = session::master(&hs, &Prk::from_bytes([3; 32]))?;
    let iats = session::application_traffic(&ms, &transcript, session::Role::Initiator)?;
    let rats = session::application_traffic(&ms, &transcript, session::Role::Responder)?;
    let next = session::next_application(&iats)?;
    let expected = [
        [
            3, 126, 105, 127, 145, 104, 203, 124, 68, 175, 88, 154, 228, 109, 199, 180, 47, 4, 89,
            156, 190, 244, 105, 137, 90, 107, 110, 179, 161, 114, 239, 168,
        ],
        [
            182, 239, 118, 153, 0, 101, 49, 198, 34, 9, 200, 139, 145, 122, 53, 131, 103, 87, 30,
            57, 17, 136, 201, 225, 90, 221, 103, 150, 115, 243, 250, 122,
        ],
        [
            250, 201, 29, 153, 65, 96, 26, 81, 155, 156, 24, 75, 31, 58, 176, 11, 20, 117, 179,
            156, 77, 125, 237, 113, 123, 57, 227, 120, 47, 158, 35, 169,
        ],
        [
            109, 178, 187, 175, 17, 11, 51, 49, 225, 138, 24, 186, 54, 64, 224, 12, 196, 43, 36,
            164, 96, 109, 219, 185, 66, 240, 166, 38, 173, 139, 150, 146,
        ],
        [
            13, 47, 242, 61, 136, 137, 79, 132, 243, 211, 215, 230, 39, 140, 16, 95, 193, 2, 188,
            14, 91, 20, 198, 198, 178, 136, 111, 6, 18, 108, 124, 151,
        ],
        [
            133, 63, 136, 95, 141, 219, 76, 56, 135, 240, 40, 187, 216, 188, 27, 250, 60, 68, 205,
            112, 71, 172, 249, 208, 101, 165, 1, 10, 41, 240, 227, 251,
        ],
        [
            244, 27, 24, 228, 158, 194, 88, 43, 78, 113, 27, 210, 71, 254, 218, 171, 124, 25, 161,
            230, 39, 164, 3, 91, 137, 88, 16, 49, 14, 107, 214, 63,
        ],
        [
            96, 39, 85, 250, 232, 247, 12, 10, 10, 169, 33, 188, 242, 52, 221, 71, 182, 146, 112,
            20, 117, 205, 196, 141, 9, 185, 199, 253, 135, 161, 138, 61,
        ],
        [
            13, 207, 224, 95, 34, 62, 185, 14, 151, 35, 239, 41, 192, 111, 84, 183, 3, 251, 97,
            112, 20, 12, 185, 3, 24, 26, 252, 194, 206, 203, 82, 94,
        ],
    ];
    for (stage, want) in [&es, &ets, &hs, &ihts, &rhts, &ms, &iats, &rats, &next]
        .into_iter()
        .zip(expected)
    {
        let mut actual = [0; 32];
        stage.expand(&[b"independent audit"], &mut actual)?;
        assert_eq!(actual, want);
    }
    assert_eq!(
        session::finished(&ms, &transcript, session::Role::Initiator)?,
        [
            64, 146, 185, 211, 181, 14, 42, 162, 95, 205, 145, 21, 172, 134, 76, 5, 243, 12, 199,
            34, 99, 150, 18, 131, 50, 194, 234, 249, 241, 128, 132, 136, 202, 183, 30, 162, 138,
            249, 110, 254, 28, 116, 90, 202, 106, 42, 46, 17, 249, 163, 68, 40, 34, 129, 214, 75,
            123, 75, 67, 243, 61, 88, 108, 62
        ]
    );
    assert_eq!(
        session::finished(&ms, &transcript, session::Role::Responder)?,
        [
            44, 142, 158, 95, 191, 247, 115, 253, 33, 155, 242, 47, 62, 226, 176, 106, 140, 202,
            53, 21, 55, 142, 181, 145, 237, 206, 241, 140, 35, 245, 238, 218, 213, 66, 243, 10,
            227, 70, 98, 83, 220, 11, 154, 131, 28, 0, 224, 143, 118, 75, 103, 56, 149, 142, 250,
            232, 104, 80, 253, 110, 12, 233, 201, 187
        ]
    );
    for sequence in [0, 1, u64::MAX] {
        let mut expected = [
            10, 57, 138, 156, 142, 230, 83, 56, 198, 93, 226, 6, 11, 64, 166, 51, 14, 76, 125, 12,
            84, 25, 223, 216,
        ];
        for (dst, b) in expected[16..].iter_mut().zip(sequence.to_be_bytes()) {
            *dst ^= b;
        }
        assert_eq!(
            session::record_material(&iats, sequence)?.nonce(),
            &expected
        );
    }
    Ok(())
}
#[cfg(all(feature = "cake", feature = "tcp"))]
#[test]
fn tcp_cross_fragment_cursors_and_cake_sequence_counters_match_normal_c() -> Result<(), Error> {
    let plaintext = [
        0, 37, 74, 111, 148, 185, 222, 3, 40, 77, 114, 151, 188, 225, 6, 43, 80, 117, 154, 191,
        228, 9, 46, 83, 120, 157, 194, 231, 12, 49, 86, 123, 160, 197, 234, 15, 52, 89, 126, 163,
        200, 237, 18, 55, 92, 129, 166, 203, 240, 21, 58, 95, 132, 169, 206, 243, 24, 61, 98, 135,
        172, 209, 246, 27, 64, 101, 138, 175, 212, 249, 30, 67, 104, 141, 178, 215, 252, 33, 70,
        107, 144, 181, 218, 255, 36, 73, 110, 147, 184, 221, 2, 39, 76, 113, 150, 187, 224, 5, 42,
        79, 116, 153, 190, 227, 8, 45, 82, 119, 156, 193, 230, 11, 48, 85, 122, 159, 196, 233, 14,
        51, 88, 125, 162, 199, 236, 17, 54, 91, 128,
    ];
    let expected = [
        43, 34, 172, 157, 240, 69, 142, 186, 252, 231, 58, 227, 78, 250, 246, 101, 64, 24, 53, 112,
        189, 132, 161, 228, 203, 156, 91, 167, 47, 79, 25, 52, 173, 19, 44, 72, 65, 105, 121, 61,
        195, 82, 159, 129, 162, 124, 69, 151, 154, 8, 187, 30, 30, 27, 249, 118, 44, 128, 40, 167,
        235, 175, 251, 68, 190, 145, 49, 239, 133, 27, 117, 142, 138, 205, 51, 192, 177, 99, 236,
        239, 178, 28, 54, 255, 125, 89, 29, 242, 68, 181, 99, 207, 128, 211, 137, 20, 237, 98, 177,
        172, 191, 180, 140, 158, 10, 251, 114, 190, 19, 185, 82, 176, 161, 199, 75, 103, 93, 5,
        188, 159, 200, 221, 89, 131, 68, 221, 83, 99, 181,
    ];
    let prk = Prk::from_bytes([
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ]);
    for cut in [0, 1, 15, 16, 17, 31, 128, 129] {
        let mut actual = plaintext;
        let mut stream = session::tcp_material(&prk)?.into_stream();
        stream.crypt(&mut actual[..cut])?;
        stream.crypt(&mut [])?;
        stream.crypt(&mut actual[cut..])?;
        assert_eq!(actual, expected);

        let mut receive = session::tcp_material(&prk)?.into_stream();
        let mut decoded = [0xa5; 129];
        receive.crypt_into(&expected[..cut], &mut decoded[..cut])?;
        let mut too_short = [0xa5; 3];
        assert_eq!(
            receive.crypt_into(&expected[..4], &mut too_short),
            Err(Error::InvalidInput)
        );
        assert_eq!(too_short, [0xa5; 3]);
        receive.crypt_into(&expected[cut..], &mut decoded[cut..])?;
        assert_eq!(decoded, plaintext);

        assert_eq!(
            stream.hmac(&[&plaintext[..cut], &plaintext[cut..]]),
            [
                185, 18, 42, 227, 159, 89, 29, 67, 9, 134, 135, 199, 83, 235, 204, 12, 209, 183,
                86, 164, 189, 217, 220, 169, 10, 189, 206, 32, 62, 31, 144, 54, 11, 59, 19, 92,
                150, 20, 114, 111, 82, 153, 129, 54, 242, 202, 145, 35, 197, 177, 78, 30, 206, 119,
                34, 16, 112, 22, 170, 79, 137, 99, 70, 7
            ]
        );
    }
    assert_eq!(
        session::protect_sequence(
            &Prk::from_bytes([
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17
            ]),
            &[0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            &0u64.to_be_bytes()
        )?,
        [245, 169, 66, 203, 89, 165, 40, 162]
    );
    assert_eq!(
        session::protect_sequence(
            &Prk::from_bytes([
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17
            ]),
            &[0, 0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            &1u64.to_be_bytes()
        )?,
        [21, 25, 200, 157, 71, 217, 39, 234]
    );
    assert_eq!(
        session::protect_sequence(
            &Prk::from_bytes([
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
                17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17
            ]),
            &[255, 255, 255, 255, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
            &18446744073709551615u64.to_be_bytes()
        )?,
        [251, 166, 101, 78, 214, 21, 37, 232]
    );
    Ok(())
}
#[cfg(feature = "aead")]
#[test]
fn rfc8439_section_2_8_2_counter_zero_is_only_the_poly1305_key() -> Result<(), Error> {
    let key = [
        128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145,
        146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
    ];
    let nonce = [7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71];
    let aad = [80, 81, 82, 83, 192, 193, 194, 195, 196, 197, 198, 199];
    let mut bytes = [
        76, 97, 100, 105, 101, 115, 32, 97, 110, 100, 32, 71, 101, 110, 116, 108, 101, 109, 101,
        110, 32, 111, 102, 32, 116, 104, 101, 32, 99, 108, 97, 115, 115, 32, 111, 102, 32, 39, 57,
        57, 58, 32, 73, 102, 32, 73, 32, 99, 111, 117, 108, 100, 32, 111, 102, 102, 101, 114, 32,
        121, 111, 117, 32, 111, 110, 108, 121, 32, 111, 110, 101, 32, 116, 105, 112, 32, 102, 111,
        114, 32, 116, 104, 101, 32, 102, 117, 116, 117, 114, 101, 44, 32, 115, 117, 110, 115, 99,
        114, 101, 101, 110, 32, 119, 111, 117, 108, 100, 32, 98, 101, 32, 105, 116, 46,
    ];
    let expected = [
        211, 26, 141, 52, 100, 142, 96, 219, 123, 134, 175, 188, 83, 239, 126, 194, 164, 173, 237,
        81, 41, 110, 8, 254, 169, 226, 181, 167, 54, 238, 98, 214, 61, 190, 164, 94, 140, 169, 103,
        18, 130, 250, 251, 105, 218, 146, 114, 139, 26, 113, 222, 10, 158, 6, 11, 41, 5, 214, 165,
        182, 126, 205, 59, 54, 146, 221, 189, 127, 45, 119, 139, 140, 152, 3, 174, 227, 40, 9, 27,
        88, 250, 179, 36, 228, 250, 214, 117, 148, 85, 133, 128, 139, 72, 49, 215, 188, 63, 244,
        222, 240, 142, 75, 122, 157, 229, 118, 210, 101, 134, 206, 198, 75, 97, 22, 26, 225, 11,
        89, 79, 9, 226, 106, 126, 144, 46, 203, 208, 96, 6, 145,
    ];
    let tag = aead::chacha20poly1305_seal(&key, &nonce, &aad, &mut bytes)?;
    assert_eq!(&bytes[..], &expected[..114]);
    assert_eq!(&tag[..], &expected[114..]);
    aead::chacha20poly1305_open(&key, &nonce, &aad, &mut bytes, &tag)?;
    assert_eq!(
        bytes,
        [
            76, 97, 100, 105, 101, 115, 32, 97, 110, 100, 32, 71, 101, 110, 116, 108, 101, 109,
            101, 110, 32, 111, 102, 32, 116, 104, 101, 32, 99, 108, 97, 115, 115, 32, 111, 102, 32,
            39, 57, 57, 58, 32, 73, 102, 32, 73, 32, 99, 111, 117, 108, 100, 32, 111, 102, 102,
            101, 114, 32, 121, 111, 117, 32, 111, 110, 108, 121, 32, 111, 110, 101, 32, 116, 105,
            112, 32, 102, 111, 114, 32, 116, 104, 101, 32, 102, 117, 116, 117, 114, 101, 44, 32,
            115, 117, 110, 115, 99, 114, 101, 101, 110, 32, 119, 111, 117, 108, 100, 32, 98, 101,
            32, 105, 116, 46
        ]
    );
    Ok(())
}

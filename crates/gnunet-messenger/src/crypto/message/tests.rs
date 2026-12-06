use super::{seal::PaddedShort, *};
use gnunet_crypto::hash512;
use gnunet_wire::official::AbsoluteTime;
use wire::body::SECRET_PREFIX_LEN;
use wire::{KeyType, body::Text, envelope::Signature};

const IDENTIFIER: [u8; 32] = [0x31; 32];
const NONCE: [u8; 24] = [0x71; 24];
const PACKED_LEN: usize = 512;
const SECRET_LEN: usize = SECRET_PREFIX_LEN + PACKED_LEN;
const PROFILES: ShortProfiles = ShortProfiles {
    body: Profile::LITTLE_255,
    padding: Profile::BIG_255,
};
const TEXT: &[u8] = b"secret";
const FILLER: [u8; PACKED_LEN - envelope::SHORT_PREFIX - TEXT.len() - padding::MIN_PADDING] =
    [0x4a; PACKED_LEN - envelope::SHORT_PREFIX - TEXT.len() - padding::MIN_PADDING];
const PRIVATE_PLAIN_LEN: usize = PACKED_LEN - wire::keys::HPKE_OVERHEAD;
const PRIVATE_FILLER: [u8; PRIVATE_PLAIN_LEN
    - envelope::SHORT_PREFIX
    - TEXT.len()
    - padding::MIN_PADDING] =
    [0x3c; PRIVATE_PLAIN_LEN - envelope::SHORT_PREFIX - TEXT.len() - padding::MIN_PADDING];
const PRIVATE_EPHEMERAL: [u8; hpke::ENCAPSULATION_BYTES] = [0x75; hpke::ENCAPSULATION_BYTES];

#[derive(Default)]
struct PrivateDraws {
    calls: usize,
    lengths: [usize; 2],
    fail_at: Option<usize>,
}

impl Entropy for PrivateDraws {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Fault> {
        let at = self.lengths.get_mut(self.calls).ok_or(Fault::Conflict)?;
        *at = output.len();
        output.fill(if self.calls == 0 {
            PRIVATE_FILLER[0]
        } else {
            PRIVATE_EPHEMERAL[0]
        });
        self.calls += 1;
        if self.fail_at == Some(self.calls) {
            return Err(Fault::Entropy);
        }
        Ok(())
    }
}

#[test]
fn private_in_place_matches_separate_hpke_seal() -> Result<(), Error> {
    let recipient = EcdheSecret::from_bytes([0x26; 32]).public_key();
    let body = Body::Text {
        text: Text::new(TEXT)?,
    };
    let mut draws = PrivateDraws::default();
    let mut output = SensitiveBuffer::<PACKED_LEN>::new();
    output.seal_private_profiled(recipient, body, PROFILES, &mut draws)?;

    let mut plain = [0; PRIVATE_PLAIN_LEN];
    let unpadded = wire::message::encode_short(
        &[0; 64],
        body,
        PROFILES.body,
        padding::Encode::Absent,
        &mut plain,
    )?;
    padding::write(
        unpadded,
        padding::Encode::ToLength {
            total: PRIVATE_PLAIN_LEN,
            noise: SensitiveBytes::new(&PRIVATE_FILLER),
        },
        PROFILES.padding,
        &mut plain,
    )?;
    let digest = hash512(&plain[64..]);
    plain[..64].copy_from_slice(&digest);
    let mut expected = [0; PACKED_LEN];
    hpke::seal_oneshot_with_ephemeral(
        recipient,
        &EcdheSecret::from_bytes(PRIVATE_EPHEMERAL),
        HPKE_INFO,
        &[],
        &plain,
        &mut expected,
    )?;
    assert_eq!(
        draws.lengths,
        [PRIVATE_FILLER.len(), PRIVATE_EPHEMERAL.len()]
    );
    assert_eq!(output.expose(), &expected);
    Ok(())
}

#[test]
fn private_preflight_preserves_previous_ciphertext_and_admitted_failures_erase() -> Result<(), Error>
{
    let recipient = EcdheSecret::from_bytes([0x26; 32]).public_key();
    let body = Body::Text {
        text: Text::new(TEXT)?,
    };
    let mut small = SensitiveBuffer::<{ PACKED_LEN - 1 }>::new();
    small.copy_from(b"previous")?;
    let mut draws = PrivateDraws::default();
    assert_eq!(
        small.seal_private_profiled(recipient, body, PROFILES, &mut draws),
        Err(Fault::Capacity.into())
    );
    assert_eq!(draws.calls, 0);
    assert_eq!(small.expose(), b"previous");

    let mut output = SensitiveBuffer::<PACKED_LEN>::new();
    for fail in [1, 2] {
        output.copy_from(b"previous")?;
        let mut draws = PrivateDraws {
            fail_at: Some(fail),
            ..PrivateDraws::default()
        };
        assert_eq!(
            output.seal_private_profiled(recipient, body, PROFILES, &mut draws),
            Err(Fault::Entropy.into())
        );
        assert_eq!(draws.calls, fail);
        assert!(output.is_empty());
    }
    Ok(())
}

#[derive(Default)]
struct Draws {
    calls: usize,
    lengths: [usize; 2],
    fail_on_filler: bool,
}

impl Entropy for Draws {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Fault> {
        let at = self.lengths.get_mut(self.calls).ok_or(Fault::Conflict)?;
        *at = output.len();
        self.calls += 1;
        if self.calls == 1 {
            output.fill(NONCE[0]);
        } else {
            output.fill(FILLER[0]);
            if self.fail_on_filler {
                return Err(Fault::Entropy);
            }
        }
        Ok(())
    }
}

#[test]
fn secret_preserves_wire_layout_and_entropy_order_when_sealed_in_place() -> Result<(), Error> {
    let key = AeadKey::from_bytes([0x28; 32]);
    let body = Body::Text {
        text: Text::new(TEXT)?,
    };
    let mut output = SensitiveBuffer::<SECRET_LEN>::new();
    let mut draws = Draws::default();
    output.seal_secret_profiled(&IDENTIFIER, &key, body, PROFILES, &mut draws)?;

    let Body::Secret {
        identifier,
        nonce,
        mac,
        data,
    } = Body::decode(Kind::SECRET, output.expose(), PROFILES.body)?
    else {
        return Err(Fault::Conflict.into());
    };
    assert_eq!(identifier, &IDENTIFIER);
    assert_eq!(nonce, &NONCE);
    assert_eq!(draws.lengths, [NONCE.len(), FILLER.len()]);
    let mut expected = [0u8; PACKED_LEN];
    let unpadded = wire::message::encode_short(
        &[0; 64],
        body,
        PROFILES.body,
        padding::Encode::Absent,
        &mut expected,
    )?;
    padding::write(
        unpadded,
        padding::Encode::ToLength {
            total: PACKED_LEN,
            noise: SensitiveBytes::new(&FILLER),
        },
        PROFILES.padding,
        &mut expected,
    )?;
    let digest = hash512(&expected[64..]);
    expected[..64].copy_from_slice(&digest);
    let tag = aead::xchacha20poly1305_seal(&key.0, &NONCE, &[], &mut expected)?;
    assert_eq!(mac, &tag);
    assert_eq!(data.expose(), &expected);
    Ok(())
}

#[test]
fn secret_preflight_preserves_output_and_partial_entropy_failure_erases_it() -> Result<(), Error> {
    let key = AeadKey::from_bytes([0x28; 32]);
    let body = Body::Text {
        text: Text::new(TEXT)?,
    };
    let mut small = SensitiveBuffer::<{ SECRET_LEN - 1 }>::new();
    small.copy_from(b"previous")?;
    let mut draws = Draws {
        fail_on_filler: true,
        ..Draws::default()
    };
    assert_eq!(
        small.seal_secret_profiled(&IDENTIFIER, &key, body, PROFILES, &mut draws),
        Err(Fault::Capacity.into()),
    );
    assert_eq!(draws.calls, 0);
    assert_eq!(small.expose(), b"previous");

    let mut output = SensitiveBuffer::<SECRET_LEN>::new();
    output.copy_from(b"previous")?;
    assert_eq!(
        output.seal_secret_profiled(&IDENTIFIER, &key, body, PROFILES, &mut draws),
        Err(Fault::Entropy.into()),
    );
    assert_eq!(draws.calls, 2);
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn secret_open_publishes_only_a_valid_short() -> Result<(), Error> {
    let key = AeadKey::from_bytes([0x28; 32]);
    let text = Body::Text {
        text: Text::new(TEXT)?,
    };
    let mut placeholder = [0; envelope::SIGNATURE_LEN];
    placeholder[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let header = envelope::Header {
        signature: Signature::new(&placeholder)?,
        timestamp: AbsoluteTime::from_micros(42),
        sender_id: &[0; 32],
        previous: &[0; 64],
        kind: Kind::SECRET,
    };

    let mut frame = SensitiveBuffer::<{ envelope::HEADER_LEN + SECRET_LEN }>::new();
    let mut output = SensitiveBuffer::<{ PACKED_LEN * 2 }>::new();
    for (nonce_byte, expected) in [
        (0x71, None),
        (0x72, Some(Fault::Authentication)),
        (0x73, Some(Fault::Malformed)),
    ] {
        let mut ciphertext = [0; PACKED_LEN];
        PaddedShort::new(text, PROFILES, 0)?.encode(&mut ciphertext, &mut Draws::default())?;
        match expected {
            Some(Fault::Authentication) => ciphertext[0] ^= 1,
            Some(Fault::Malformed) => {
                ciphertext[PACKED_LEN - 2..].fill(0);
                signature::write_short_hash(&mut ciphertext)?;
            }
            _ => {}
        }
        let nonce = [nonce_byte; 24];
        let mac = aead::xchacha20poly1305_seal(&key.0, &nonce, &[], &mut ciphertext)?;
        frame.encode_message(
            header,
            Body::Secret {
                identifier: &IDENTIFIER,
                nonce: &nonce,
                mac: &mac,
                data: SensitiveBytes::new(&ciphertext),
            },
            PROFILES.body,
            padding::Encode::Absent,
        )?;
        let message = frame.message(PROFILES.body, padding::Decode::Absent)?;
        output.copy_from(&[0x33; PACKED_LEN + 1])?;
        let opened = output.open_secret_with_profiles(
            message,
            &IDENTIFIER,
            &key,
            PROFILES.body,
            PROFILES.padding,
        );
        if let Some(expected) = expected {
            assert_eq!(opened.err(), Some(expected.into()));
            assert!(output.is_empty());
        } else {
            let Body::Text { text } = opened?.short().body() else {
                return Err(Fault::Conflict.into());
            };
            assert_eq!(text.content().expose(), TEXT);
        }
    }
    Ok(())
}

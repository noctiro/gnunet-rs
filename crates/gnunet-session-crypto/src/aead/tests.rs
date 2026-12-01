#![expect(
    clippy::panic_in_result_fn,
    reason = "Compare exact counter output, authenticated bytes and failure erasure."
)]

use super::*;

#[test]
fn complete_batches_and_tails_match_single_blocks_through_the_final_counter() -> Result<(), Error> {
    const LENGTH: usize = 1097;
    let key = [0x53; 32];
    let nonce = [0x28; 12];
    let input = [0xc9; LENGTH];
    let mut expected = [0; LENGTH];
    let mut separate = [0; LENGTH];
    let mut inplace = input;
    for len in [0_usize, 1, 63, 64, 65, 511, 512, 513, 1024, LENGTH] {
        let prior =
            u32::try_from(len.div_ceil(64).saturating_sub(1)).map_err(|_| Error::Overflow)?;
        let start = u32::MAX - prior;
        let at_start = || {
            let mut core = Core::new((&key).into(), (&nonce).into());
            core.set_block_pos(start);
            core
        };
        let mut reference = at_start();
        let mut mask = Zeroizing::new([0; 64]);
        for bytes in expected[..len].chunks_mut(64) {
            reference.write_keystream_block((&mut *mask).into());
            for (byte, stream) in bytes.iter_mut().zip(mask.iter()) {
                *byte = 0xc9 ^ stream;
            }
        }
        Payload::separate(&input[..len], &mut separate[..len])?.apply(at_start());
        assert_eq!(separate[..len], expected[..len]);

        inplace[..len].copy_from_slice(&input[..len]);
        Payload::in_place(&mut inplace[..len]).apply(at_start());
        assert_eq!(inplace[..len], expected[..len]);
    }
    Ok(())
}

#[test]
fn separate_open_preserves_ciphertext_and_erases_only_the_destination_on_failure()
-> Result<(), Error> {
    const LEN: usize = 1200;
    let key = [0x97; 32];
    let nonce = [0x62; 12];
    let aad = b"bound context";
    let input = [0x7e; LEN];
    let mut wire = input;
    let tag = chacha20poly1305_seal(&key, &nonce, aad, &mut wire)?;
    let mut output = [0x45; LEN + 8];

    let written = open(
        &key,
        &nonce,
        aad,
        Payload::separate(&wire, &mut output[..LEN])?,
        &tag,
    )?;
    assert_eq!(written, input);
    assert_eq!(output[LEN..], [0x45; 8]);

    let original = wire;
    assert_eq!(
        open(
            &key,
            &nonce,
            b"different context",
            Payload::separate(&wire, &mut output[..LEN])?,
            &tag,
        ),
        Err(Error::Authentication)
    );
    assert_eq!(wire, original);
    assert_eq!(output[..LEN], [0; LEN]);
    assert_eq!(output[LEN..], [0x45; 8]);

    assert!(matches!(
        Payload::separate(&wire, &mut output),
        Err(Error::Capacity)
    ));
    assert_eq!(output[LEN..], [0x45; 8]);
    Ok(())
}

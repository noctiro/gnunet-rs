use super::*;
use gnunet_crypto::hash256;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Checkpoint test asserts the decoded image after fallible I/O"
)]
fn checkpoint_checks_uid_order_across_blocks_and_rejects_partial_images() -> Result<(), CodecError>
{
    let entries = SNAPSHOT_BATCH_ROWS as u64 + 1;
    let rows: Vec<_> = (1..=entries)
        .map(|uid| Stored {
            meta: Meta {
                uid,
                key: [3; 64],
                kind: 7,
                priority: 1,
                anonymity: 0,
                replication: 0,
                expiration: AbsoluteTime::UNIX_EPOCH,
            },
            len: 11,
            digest: [1; 32],
        })
        .collect();
    let mut encoded = Vec::new();
    write_snapshot(&mut encoded, &rows, 7, entries + 1)?;
    let decoded = read_snapshot(encoded.as_slice(), Limits::default())?;
    let (sequence, highwater, decoded, usage) = decoded.into_parts();
    assert_eq!((sequence, highwater), (7, entries + 1));
    assert!(decoded.iter().eq(&rows));
    assert_eq!(
        usage,
        Usage {
            entries,
            value_bytes: entries * 11
        }
    );

    let last_row = HEADER_BYTES + SNAPSHOT_BATCH_ROWS * STORED_BYTES;
    assert!(matches!(
        read_snapshot(&encoded[..last_row + STORED_BYTES - 1], Limits::default()),
        Err(CodecError::Corrupt)
    ));
    // A duplicate UID must be rejected even when the whole image is sealed.
    put64(&mut encoded, last_row, entries - 1);
    let digest_position = encoded.len() - TRAILER_BYTES;
    let digest = hash256(&encoded[..digest_position]);
    encoded[digest_position..digest_position + digest.len()].copy_from_slice(&digest);
    assert!(matches!(
        read_snapshot(encoded.as_slice(), Limits::default()),
        Err(CodecError::Corrupt)
    ));
    Ok(())
}

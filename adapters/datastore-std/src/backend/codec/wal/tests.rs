#![expect(
    clippy::panic_in_result_fn,
    reason = "WAL assertions follow fallible framing and I/O"
)]

use super::*;
use gnunet_crypto::hash256;
use gnunet_datastore::backend::Meta;
use gnunet_wire::official::AbsoluteTime;
use std::io;

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    writes: usize,
}

impl Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(bytes);
        self.writes += 1;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn original_record_bytes_span_bounded_writes_and_replay_reuses_delete_storage()
-> Result<(), CodecError> {
    let row = Stored {
        meta: Meta {
            uid: 129,
            key: [0x73; 64],
            kind: 9,
            priority: 5,
            anonymity: 2,
            replication: 3,
            expiration: AbsoluteTime::from_micros(123_456),
        },
        len: 4,
        digest: [0x7f; 32],
    };
    let deletes = (1..=128).collect::<Vec<_>>();
    let mut output = Output::default();
    let bytes = write_tx(
        &mut output,
        25,
        129,
        Mutation::Batch {
            upsert: Some(&row),
            deletes: &deletes,
        },
    )?;
    assert_eq!(bytes, 18_656);
    assert_eq!(output.writes, 3);
    assert_eq!(
        hash256(&output.bytes),
        [
            0x30, 0x77, 0x35, 0x64, 0x77, 0x89, 0xc5, 0xde, 0x49, 0xb2, 0x69, 0x58, 0x07, 0x1b,
            0x1a, 0xaa, 0x42, 0x71, 0x8a, 0xef, 0x1c, 0xad, 0xcd, 0xcf, 0xf3, 0x88, 0x64, 0x45,
            0xa1, 0xf0, 0xa9, 0x4b,
        ]
    );
    write_tx(&mut output, 26, 129, Mutation::delete(&[129]))?;
    write_tx(&mut output, 27, 129, Mutation::Clear)?;
    assert_eq!(output.writes, 5);

    let mut input = output.bytes.as_slice();
    let limits = Limits::default();
    let mut scratch = Scratch::default();
    assert!(matches!(
        read_tx(&mut input, limits, &mut scratch)?,
        TxRead::Complete {
            seq: 25,
            hwm: 129,
            bytes: 18_656,
            mutation: Some(Mutation::Batch { upsert: Some(decoded), deletes: ids }),
        } if *decoded == row && ids == deletes
    ));
    let allocation = scratch.deletes.as_ptr();
    assert!(matches!(
        read_tx(&mut input, limits, &mut scratch)?,
        TxRead::Complete {
            seq: 26,
            mutation: Some(Mutation::Batch {
                upsert: None,
                deletes: [129]
            }),
            ..
        }
    ));
    assert_eq!(scratch.deletes.as_ptr(), allocation);
    assert!(matches!(
        read_tx(&mut input, limits, &mut scratch)?,
        TxRead::Complete {
            seq: 27,
            mutation: Some(Mutation::Clear),
            ..
        }
    ));
    assert!(matches!(read_tx(input, limits, &mut scratch)?, TxRead::End));
    Ok(())
}

#[test]
fn short_group_distinguishes_a_torn_slot_from_a_complete_corrupt_slot() -> Result<(), CodecError> {
    let mut encoded = Vec::new();
    assert!(matches!(
        write_tx(&mut encoded, 2, 3, Mutation::delete(&[3, 2])),
        Err(CodecError::InvalidInput)
    ));
    assert!(encoded.is_empty());
    write_tx(&mut encoded, 2, 3, Mutation::delete(&[2, 3]))?;
    let limits = Limits::default();
    let mut scratch = Scratch::default();
    let cut = HEADER_BYTES + OP_BYTES + 3;
    assert!(matches!(
        read_tx(&encoded[..cut], limits, &mut scratch)?,
        TxRead::Torn { bytes_read } if bytes_read == cut as u64
    ));
    encoded[HEADER_BYTES + 16] = 1;
    assert!(matches!(
        read_tx(&encoded[..cut], limits, &mut scratch),
        Err(CodecError::Corrupt)
    ));
    Ok(())
}

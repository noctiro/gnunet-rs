//! Official PEERSTORE record framing across output storage modes.

use gnunet_types::Error;
use gnunet_wire::official::peerstore::{Envelope, RECORD_PREFIX, Record, Request, Response};

#[test]
fn prepared_records_write_complete_wire_bytes_without_touching_the_suffix() -> Result<(), Error> {
    let envelope = Envelope {
        rid: 0x0102_0304,
        options: 1,
        reserved: 0x0506,
        record: Record {
            peer: [0x87; 32],
            expiry: 0x1011_1213_1415_1617,
            subsystem: Some(b""),
            key: Some(b"k"),
            value: b"\x80\0",
        },
    };

    let length = RECORD_PREFIX + 5;
    let mut expected = [0; RECORD_PREFIX + 5];
    expected[..4].copy_from_slice(&[0, 65, 3, 52]);
    expected[4..36].fill(0x87);
    expected[36..60].copy_from_slice(&[
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 1, 2, 3, 4, 0, 0, 0, 1, 0, 2, 0, 2, 0, 1,
        5, 6,
    ]);
    expected[60..].copy_from_slice(b"\0k\0\x80\0");

    let store = envelope.prepare_store()?;
    let mut output = [0xff; RECORD_PREFIX + 7];
    assert_eq!(store.encoded_len(), length);
    assert_eq!(
        store.encode(&mut output[..length - 1]),
        Err(Error::Capacity)
    );
    assert_eq!(output, [0xff; RECORD_PREFIX + 7]);
    assert_eq!(store.encode(&mut output)?, length);
    assert_eq!(output[..length], expected);
    assert_eq!(output[length..], [0xff; 2]);
    assert_eq!(
        Request::decode(&output[..length])?,
        Request::Store(envelope)
    );

    let reply = envelope.prepare_record()?;
    expected[3] = 54;
    assert_eq!(reply.encode(&mut output)?, length);
    assert_eq!(output[..length], expected);
    assert_eq!(reply.prefix()?, expected[..RECORD_PREFIX]);
    assert_eq!(
        Response::decode(&output[..length])?,
        Response::Record(envelope)
    );
    #[cfg(feature = "alloc")]
    assert_eq!(reply.encode_owned()?.bytes(), expected);

    let invalid = Request::Store(Envelope {
        record: Record {
            key: Some(b"k\0x"),
            ..envelope.record
        },
        ..envelope
    });
    assert_eq!(invalid.encode(&mut output), Err(Error::InvalidInput));
    assert_eq!(output[..length], expected);
    Ok(())
}

use super::{CHECKSUM_BYTES, Snapshot, decode};
use crate::auto_share::{Error, Limits};
use gnunet_crypto::hash512;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Compare the exact existing format bytes"
)]
fn existing_genesis_image_reads_and_writes_identically() -> Result<(), Error> {
    let task = [42; 32];
    let mut expected = [
        b"FSASHR03".as_slice(),
        task.as_slice(),
        b"\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0",
    ]
    .concat();
    expected.extend_from_slice(&hash512(&expected));
    let size = expected.len();
    let state = decode(&mut expected.as_slice(), size, &task, Limits::default())?;
    assert_eq!(state.generation, 1);
    assert_eq!(state.next, 1);
    assert!(state.versions.is_empty());

    let encoded = Snapshot {
        task_id: &task,
        generation: 1,
        next: 1,
        versions: &[],
    }
    .prepare()?;
    let mut actual = Vec::new();
    encoded.write(&mut actual)?;
    assert_eq!(encoded.len(), size);
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn checksum_covers_unread_bytes_after_an_early_parse_error() {
    let mut image = vec![0; 24 * 1024];
    image.extend_from_slice(&hash512(&image));
    let size = image.len();
    let open = |mut data: &[u8]| decode(&mut data, size, &[0; 32], Limits::default());
    assert!(matches!(
        open(&image),
        Err(Error::Binding("foreign auto-share image"))
    ));
    image[size - CHECKSUM_BYTES - 1] ^= 1;
    assert!(matches!(
        open(&image),
        Err(Error::Binding("auto-share image checksum"))
    ));
}

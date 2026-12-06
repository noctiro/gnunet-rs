use super::{CHECKSUM_BYTES, Snapshot, decode};
use crate::{
    auto_share::{
        Error, Limits,
        catalog::{EntryKind, Phase, TaskRef, Version},
    },
    durable::store::ManifestBinding,
};
use gnunet_crypto::hash512;
use std::num::NonZeroU64;

#[test]
fn genesis_image_reads_and_writes_identically() -> Result<(), Error> {
    let task = [42; 32];
    let mut expected = [
        b"FSASHR06".as_slice(),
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
fn ready_versions_keep_original_wal_caps_inside_their_charge() -> Result<(), Error> {
    let task = |name: &[u8], identity, capacity| -> Result<TaskRef, Error> {
        Ok(TaskRef {
            name: name.to_vec(),
            manifest: ManifestBinding {
                task_id: [identity; 32],
                digest: [identity; 64],
            },
            wal_capacity: NonZeroU64::new(capacity)
                .ok_or(Error::Binding("invalid fixture WAL capacity"))?,
        })
    };
    let mut version = Version {
        id: 1,
        name: b"example".to_vec(),
        fingerprint: [0; 64],
        kind: EntryKind::File,
        phase: Phase::Ready,
        tasks: vec![task(b"content", 1, 512)?, task(b"keyword-0", 2, 768)?],
        metadata: Vec::new(),
        uri: Vec::new(),
        charged: 1280,
        replies: Vec::new(),
    };
    let task_id = [42; 32];
    let reopen = |version: &Version| {
        let encoded = Snapshot {
            task_id: &task_id,
            generation: 2,
            next: 2,
            versions: std::slice::from_ref(version),
        }
        .prepare()?;
        let mut bytes = Vec::new();
        encoded.write(&mut bytes)?;
        decode(
            &mut bytes.as_slice(),
            encoded.len(),
            &task_id,
            Limits::default(),
        )
    };

    let recovered = reopen(&version)?;
    let capacities = recovered.versions[0]
        .tasks
        .iter()
        .map(|task| task.wal_capacity.get());
    assert!(capacities.eq([512, 768]));

    version.charged -= 1;
    assert!(matches!(
        reopen(&version),
        Err(Error::Binding("task WAL capacity exceeds version charge"))
    ));
    version.phase = Phase::Complete;
    assert!(reopen(&version).is_ok());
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

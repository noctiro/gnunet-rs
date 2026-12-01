//! Exact on-disk facts and original append ordinals through native recovery.
#![expect(
    clippy::panic_in_result_fn,
    reason = "check the actual durable catalog and query outcomes"
)]

use super::{Inventory, StoredFact};
use crate::test_support::{TestDir, TestResult};
use gnunet_gnsrecord::{ZoneKey, ZoneKeyType};
use gnunet_revocation::Certificate;
use gnunet_snapshot_host::{
    Namespace,
    backend::{Limits, Store},
};
use gnunet_types::Error;
use zeroize::Zeroizing;

fn zone(value: u8) -> ZoneKey {
    ZoneKey::new(ZoneKeyType::Edkey, [value; 32])
}

// Public structural fixtures exercise recovery without minting a fresh verified proof.
fn row(value: u8) -> [u8; 396] {
    let cert = Certificate::from_parts(
        zone(value),
        100,
        0,
        &std::array::from_fn(|i| i as u64),
        &[0; 64],
    );
    let mut bytes = [0; 396];
    bytes[..8].copy_from_slice(&110_u64.to_be_bytes());
    bytes[8..12].copy_from_slice(&3_u32.to_be_bytes());
    bytes[12..16].copy_from_slice(&2_u32.to_be_bytes());
    bytes[16..24].copy_from_slice(&60_u64.to_be_bytes());
    bytes[24..].copy_from_slice(cert.bytes());
    bytes
}

fn on_disk_image(order: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut bytes = b"GNRVDB01".to_vec();
    bytes.extend_from_slice(&(order.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&[0; 4]);
    for &value in order {
        bytes.extend_from_slice(&row(value));
    }
    Zeroizing::new(bytes)
}

#[test]
fn append_preserves_the_disk_layout_and_replication_ordinals() -> TestResult {
    let scratch = TestDir::new()?;
    let path = scratch.0.join("inventory");
    let limits = Limits::default();
    let namespace = Namespace::Revocation;
    let (mut disk, loaded) = Store::open(namespace, &path, limits)?;
    let mut inventory = Inventory::recover(loaded, 3, limits.body_bytes)?;
    let receipt = disk.commit(0, inventory.genesis_body()?)?;
    inventory.finish_genesis(receipt)?;

    for (ordinal, value) in [3, 1, 0].into_iter().enumerate() {
        let key = zone(value);
        let (body, update) = inventory.prepare(row(value))?;
        assert_eq!(inventory.len(), ordinal);
        assert!(!inventory.revoked(key));
        let receipt = disk.commit(inventory.generation(), body)?;
        assert!(!inventory.revoked(key));
        inventory.publish(update, receipt)?;
        assert!(inventory.revoked(key));
        assert_eq!(
            inventory
                .fact(ordinal)
                .ok_or(Error::Stale)?
                .proof()?
                .public()?,
            key
        );
        if ordinal == 0 {
            assert!(matches!(
                inventory.prepare(row(value)),
                Err(Error::Conflict)
            ));
        }
    }
    assert!(matches!(inventory.prepare(row(2)), Err(Error::Capacity)));
    assert!(!inventory.revoked(zone(2)));
    drop(disk);

    let (disk, loaded) = Store::open(namespace, &path, limits)?;
    assert_eq!(loaded.generation(), 4);
    assert_eq!(
        loaded.into_body().as_slice(),
        on_disk_image(&[3, 1, 0]).as_slice()
    );
    drop(disk);
    let (_disk, loaded) = Store::open(namespace, &path, limits)?;
    let reopened = Inventory::recover(loaded, 3, limits.body_bytes)?;
    assert_eq!(reopened.generation(), 4);
    let restored = reopened
        .facts()
        .map(StoredFact::proof)
        .map(|proof| proof?.public())
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(restored, [zone(3), zone(1), zone(0)]);
    assert!(reopened.revoked(zone(1)) && !reopened.revoked(zone(2)));
    Ok(())
}

#[test]
fn recovery_refuses_duplicate_keys_in_distinct_append_positions() -> TestResult {
    let scratch = TestDir::new()?;
    let path = scratch.0.join("inventory");
    let limits = Limits::default();
    let namespace = Namespace::Revocation;
    let (mut disk, _) = Store::open(namespace, &path, limits)?;
    disk.commit(0, on_disk_image(&[1, 3, 1]))?;
    drop(disk);
    let (_disk, loaded) = Store::open(namespace, path, limits)?;
    assert!(matches!(
        Inventory::recover(loaded, 3, limits.body_bytes),
        Err(Error::Conflict)
    ));
    Ok(())
}

#[test]
fn unrelated_generation_cannot_install_an_append() -> TestResult {
    let scratch = TestDir::new()?;
    let path = scratch.0.join("inventory");
    let limits = Limits::default();
    let namespace = Namespace::Revocation;
    let (mut disk, loaded) = Store::open(namespace, path, limits)?;
    let mut inventory = Inventory::recover(loaded, 3, limits.body_bytes)?;
    let genesis = disk.commit(0, inventory.genesis_body()?)?;
    inventory.finish_genesis(genesis)?;
    let (body, update) = inventory.prepare(row(3))?;
    let original = disk.commit(inventory.generation(), body)?;
    let later = disk.commit(original.generation(), on_disk_image(&[3, 1]))?;
    assert!(matches!(
        inventory.publish(update, later),
        Err(Error::OutcomeUnknown)
    ));
    assert!(inventory.is_blocked());
    assert_eq!(inventory.generation(), 1);
    assert!(inventory.is_empty());
    Ok(())
}

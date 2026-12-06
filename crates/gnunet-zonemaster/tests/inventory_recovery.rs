//! A replacement NAMESTORE monitor cannot recover events from the old MQ.

#![cfg(feature = "alloc")]

use gnunet_gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType, serialize};
use gnunet_identity::{KEY_LEN, KeyType, SecretKey};
use gnunet_zonemaster::{
    Error,
    material::{self, Destinations, Input, Prepared, StreamObservation},
    schedule::{Core, Kind, Limits, Submission, Work},
};

#[test]
fn paired_publication_requires_readback_of_its_exact_private_ciphertext() -> Result<(), Error> {
    let mut raw_key = [0x23; KEY_LEN];
    raw_key[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::new(raw_key)?;
    let prepare = |octet| {
        let mut encoded = [0; 128];
        let records = [
            RecordData {
                expiration_time: 100,
                record_type: RecordType::A,
                flags: RecordFlags::PRIVATE,
                data: &[192, 0, 2, octet],
            },
            RecordData {
                expiration_time: 100,
                record_type: RecordType::A,
                flags: RecordFlags::NONE,
                data: &[192, 0, 2, 2],
            },
        ];
        let width = serialize(&records, &mut encoded)?;
        material::prepare(
            Input {
                zone: key.view()?,
                label: b"host",
                records: RecordSet::parse(&encoded[..width], records.len(), 2)?,
                source_expiry: 100,
            },
            10,
            material::Limits::default(),
            |_| false,
            Destinations::PublicAndLocal,
        )?
        .ok_or(Error::NotFound)
    };
    let mut newer = prepare(3)?.into_sealing()?;
    let assignment = newer.request()?.after(Some(200))?;
    let newer = newer.seal(assignment)?;
    let newer = newer.local().ok_or(Error::NotFound)?;

    #[derive(Clone, Copy)]
    enum Readback {
        Exact,
        Newer,
        Miss,
        Lost,
    }
    for observation in [
        Readback::Exact,
        Readback::Newer,
        Readback::Miss,
        Readback::Lost,
    ] {
        let mut core = Core::new(Limits::default(), true)?;
        let source = core.source_started(Kind::Monitor, 10)?;
        core.monitor_synchronized(source)?;
        let job = core
            .submit(
                Submission {
                    source,
                    key: &key,
                    label: b"host",
                    prepared: Some(prepare(1)?),
                    expires: 90,
                },
                10,
            )?
            .ok_or(Error::NotFound)?;
        let mut sealing = core
            .take_sealing(10)?
            .ok_or(Error::NotFound)?
            .input
            .into_sealing()?;
        let assignment = sealing.request()?.after(None)?;
        assert!(core.sealed(job, sealing.seal(assignment), 11)?);
        let Some(Work::Cache { block, .. }) = core.next_work(11)? else {
            return Err(Error::Conflict);
        };
        let original = block.bytes().to_vec();
        assert_eq!(newer.query(), block.query());
        assert!(newer.expires() > block.expires());
        core.native_queued(job, false)?;
        assert_eq!(core.cache_stored(job)?, Some(*newer.query()));
        assert!(core.next_work(12)?.is_none());
        assert_eq!(core.retired(job), Err(Error::WouldBlock));

        match observation {
            Readback::Exact => assert!(core.cache_readback(job, Some(&original))?),
            Readback::Newer => assert!(!core.cache_readback(job, Some(newer.bytes()))?),
            Readback::Miss => assert!(!core.cache_readback(job, None)?),
            Readback::Lost => core.cache_failed(job)?,
        }
        if matches!(observation, Readback::Exact) {
            assert!(matches!(core.next_work(13)?, Some(Work::Public { .. })));
        } else {
            assert!(matches!(core.next_work(13)?, Some(Work::Finish { .. })));
        }
    }
    Ok(())
}

#[test]
fn monitor_loss_reconciles_before_the_periodic_deadline() -> Result<(), Error> {
    let limits = Limits::default();
    let mut core = Core::new(limits, true)?;
    let monitor = core.source_started(Kind::Monitor, 10)?;
    assert_eq!(core.inventory_at(10), None);
    core.monitor_synchronized(monitor)?;
    let inventory = core.source_started(Kind::Inventory, 10)?;
    core.inventory_finished(inventory, 20)?;
    assert_eq!(core.inventory_at(21), Some(10 + limits.window));

    core.source_lost(monitor)?;
    let replacement = core.source_started(Kind::Monitor, 30)?;
    assert_eq!(core.inventory_at(30), None);
    assert_eq!(
        core.source_started(Kind::Inventory, 30),
        Err(Error::NotReady)
    );
    assert_eq!(core.monitor_synchronized(monitor), Err(Error::Stale));
    core.monitor_synchronized(replacement)?;
    assert_eq!(core.inventory_at(31), Some(31));
    assert_eq!(core.inventory_credit_delay(), None);
    let interrupted = core.source_started(Kind::Inventory, 31)?;
    core.source_lost(interrupted)?;

    let recovered = core.source_started(Kind::Inventory, 32)?;
    assert_eq!(core.inventory_finished(interrupted, 33), Err(Error::Stale));
    core.inventory_finished(recovered, 34)?;
    assert_eq!(core.inventory_at(34), Some(32 + limits.window));
    assert!(core.inventory_credit_delay().is_some());
    Ok(())
}

#[test]
fn publication_reconciliation_survives_active_inventory() -> Result<(), Error> {
    let limits = Limits::default();
    let mut core = Core::new(limits, true)?;
    let monitor = core.source_started(Kind::Monitor, 10)?;
    core.monitor_synchronized(monitor)?;
    let initial = core.source_started(Kind::Inventory, 10)?;
    core.inventory_finished(initial, 20)?;

    let scheduled = 10 + limits.window;
    let periodic = core.source_started(Kind::Inventory, scheduled)?;
    let credit_delay = core.inventory_credit_delay().ok_or(Error::NotReady)?;
    core.request_reconciliation();
    core.request_reconciliation();
    assert_eq!(core.inventory_at(scheduled), None);
    assert_eq!(core.inventory_credit_delay(), Some(credit_delay));

    let now = scheduled + 1;
    core.inventory_finished(periodic, now)?;
    assert_eq!(core.inventory_at(now), Some(now));
    let recovery = core.source_started(Kind::Inventory, now)?;
    assert_eq!(core.inventory_credit_delay(), None);

    core.source_lost(recovery)?;
    let retry = core.source_started(Kind::Inventory, now + 1)?;
    core.inventory_finished(retry, now + 2)?;
    assert_eq!(core.inventory_at(now + 2), Some(now + 1 + limits.window));
    Ok(())
}

fn address(key: &SecretKey, octet: u8, now: u64) -> Result<Option<Prepared>, Error> {
    let data = [192, 0, 2, octet];
    let mut encoded = [0; 128];
    let length = serialize(
        &[RecordData {
            expiration_time: now + 100,
            record_type: RecordType::A,
            flags: RecordFlags::PRIVATE,
            data: &data,
        }],
        &mut encoded,
    )?;
    material::prepare(
        Input {
            zone: key.view()?,
            label: b"host",
            records: RecordSet::parse(&encoded[..length], 1, 1)?,
            source_expiry: now + 100,
        },
        now,
        material::Limits::default(),
        |_| false,
        Destinations::PublicAndLocal,
    )
}

#[test]
fn old_inventory_cannot_replace_post_sync_monitor_updates() -> Result<(), Error> {
    let mut raw_key = [0x23; KEY_LEN];
    raw_key[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::new(raw_key)?;
    let mut core = Core::new(Limits::default(), true)?;
    let monitor = core.source_started(Kind::Monitor, 10)?;
    core.monitor_synchronized(monitor)?;
    let old = core.source_started(Kind::Inventory, 10)?;
    let row = |source, octet, now| {
        Ok::<_, Error>(Submission {
            source,
            key: &key,
            label: b"host",
            prepared: address(&key, octet, now)?,
            expires: now + 90,
        })
    };
    let old_job = core.submit(row(old, 1, 11)?, 11)?.ok_or(Error::NotFound)?;

    core.source_lost(monitor)?;
    assert!(core.cancelled(old_job)?);
    let monitor = core.source_started(Kind::Monitor, 12)?;
    core.monitor_synchronized(monitor)?;
    assert_eq!(core.inventory_finished(old, 12), Err(Error::Stale));
    assert_eq!(core.submit(row(old, 1, 12)?, 12), Err(Error::Stale));
    assert_eq!(
        core.source_started(Kind::Inventory, 12),
        Err(Error::Conflict)
    );
    core.source_lost(old)?;
    let recovered = core.source_started(Kind::Inventory, 13)?;
    let resumed_job = core
        .submit(row(recovered, 1, 13)?, 13)?
        .ok_or(Error::NotFound)?;
    // When a monitor row needs confirmation, the original observation still
    // cancels old work and fences the inventory without admitting a worker.
    let mut observed = row(monitor, 2, 14)?;
    observed.prepared = None;
    assert_eq!(core.submit(observed, 14)?, None);
    assert!(core.cancelled(resumed_job)?);
    assert_eq!(core.submit(row(recovered, 1, 15)?, 15)?, None);
    let new_job = core
        .submit(row(monitor, 2, 16)?, 16)?
        .ok_or(Error::NotFound)?;
    // The fresh inventory is itself a snapshot: the monitor can see a later
    // commit before the matching old record reaches the inventory client.
    assert_eq!(core.submit(row(recovered, 1, 17)?, 17)?, None);
    assert!(!core.cancelled(new_job)?);
    core.inventory_finished(recovered, 18)?;
    Ok(())
}

#[test]
fn delayed_withdrawal_replaces_local_ciphertext_without_renewing_delayed_records()
-> Result<(), Error> {
    let mut raw_key = [0x23; KEY_LEN];
    raw_key[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::new(raw_key)?;
    let withdrawal = RecordData {
        expiration_time: 120,
        record_type: RecordType::TOMBSTONE,
        flags: RecordFlags::MAINTENANCE.union(RecordFlags::PRIVATE),
        data: &[],
    };
    let nickname = RecordData {
        expiration_time: 500,
        record_type: RecordType::NICK,
        flags: RecordFlags::SUPPLEMENTAL,
        data: b"zone\0",
    };
    let ordinary = RecordData {
        expiration_time: 20,
        record_type: RecordType::A,
        flags: RecordFlags::RELATIVE_EXPIRATION.union(RecordFlags::PRIVATE),
        data: &[192, 0, 2, 1],
    };
    let prepare = |records: &[RecordData<'_>], opened_at, destinations| {
        let mut encoded = [0; 128];
        let width = serialize(records, &mut encoded)?;
        material::prepare_from_stream(
            Input {
                zone: key.view()?,
                label: b"host",
                records: RecordSet::parse(&encoded[..width], records.len(), 3)?,
                source_expiry: 120,
            },
            StreamObservation::new(opened_at, 200, 230)?,
            material::Limits::default(),
            |_| false,
            destinations,
        )
    };
    let local = Destinations::PublicAndLocal;
    let records = [withdrawal, nickname];
    assert!(matches!(
        prepare(&records, 121, local),
        Err(Error::Deadline)
    ));
    assert!(matches!(
        prepare(&[withdrawal, ordinary], 100, local),
        Err(Error::Deadline)
    ));
    assert!(prepare(&records, 100, Destinations::PublicOnly)?.is_none());

    let mut plan = prepare(&records, 100, local)?
        .ok_or(Error::NotFound)?
        .into_sealing()?;
    let assignment = plan.request()?.after(Some(400))?;
    let sealed = plan.seal(assignment)?;
    assert!(sealed.public().is_none());
    let local = sealed.local().ok_or(Error::NotFound)?;
    assert_eq!(local.expires(), 401);

    let zone =
        gnunet_gnscrypto::ZoneSecret::Edkey(gnunet_crypto::gns::EdkeySecret::from_seed([0x23; 32]))
            .public_key();
    let mut label_bytes = [0; 32];
    let label = gnunet_gnscrypto::Label::normalize("host", &mut ['\0'; 32], &mut label_bytes)?;
    let opened = gnunet_gnscrypto::Block::decode(local.bytes())?
        .verify_for(zone, label)?
        .open_at(200, &mut [])?;
    assert!(opened.iter().next().is_none());
    Ok(())
}

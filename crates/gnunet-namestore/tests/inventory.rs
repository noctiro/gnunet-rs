//! One pure inventory/credit model. Every key/address is a published fixed mock.
//! Receipt calls below are explicit controlled provider/queue facts; this model
//! claims no actual durability, native MQ, encryption, entropy or key-file test.
#![cfg(feature = "alloc")]
#![forbid(unsafe_code)]
use gnunet_namestore::*;
use gnunet_types::Error;
use gnunet_wire::official::namestore::{CString, RecordSets, Records, StoreSet, encode_sets};

#[path = "inventory/cursors.rs"]
mod cursors;
#[path = "inventory/retire.rs"]
mod retire;

fn critical(_: RecordType) -> bool {
    false
}
fn limits() -> Limits {
    Limits {
        rows: 8,
        zones: 4,
        record_bytes: 1024,
        records_per_set: 8,
        batch: 8,
        image_bytes: 65536,
        retained_bytes: 524288,
        ..Limits::default()
    }
}
#[cfg(target_has_atomic = "ptr")]
fn owned_records_stay_send_sync<T: Send + Sync>() {}
fn mock() -> Result<SecretKey, Error> {
    mock_with(0x42)
}
fn mock_with(value: u8) -> Result<SecretKey, Error> {
    let mut bytes = [value; 36];
    bytes[..4].copy_from_slice(&gnunet_identity::KeyType::Eddsa.value().to_be_bytes());
    SecretKey::new(bytes)
}
fn recovered(
    key: &SecretKey,
    name: &[u8],
    serial: u64,
    record: RecordData<'_>,
) -> Result<Row, Error> {
    Row::new(
        Zone::new(key.try_clone_secret()),
        name.to_vec(),
        OwnedRecords::serialize(&[record], limits().record_bytes)?,
        None,
        serial,
    )
}
fn text(data: &[u8]) -> RecordData<'_> {
    RecordData {
        expiration_time: 1000,
        record_type: RecordType::TXT,
        flags: RecordFlags::NONE,
        data,
    }
}
fn batch(
    core: &mut Core,
    key: &SecretKey,
    items: &[(&[u8], &[RecordData<'_>])],
    atomic: bool,
) -> Result<Decision, Error> {
    let mut payloads = Vec::new();
    for (_, records) in items {
        payloads.push(OwnedRecords::serialize(records, 1024)?);
    }
    let mut sets = Vec::new();
    for ((name, _), records) in items.iter().zip(&payloads) {
        sets.push(StoreSet {
            label: CString::new(name)?,
            records: records.view()?,
            reserved: 0,
        });
    }
    let mut bytes = [0; 4096];
    let n = encode_sets(&sets, &mut bytes)?;
    core.store(
        key.view()?,
        RecordSets::new(
            &bytes[..n],
            u16::try_from(items.len()).map_err(|_| Error::Capacity)?,
        )?,
        atomic,
        100,
    )
}
fn committed(core: &mut Core, decision: Decision) -> Result<Committed, Error> {
    let Decision::Prepared(t) = decision else {
        return Err(Error::NotReady);
    };
    if !matches!(core.commit(&t), Err(Error::NotReady)) {
        return Err(Error::Conflict);
    }
    core.queued(&t)?;
    core.commit(&t)
}
fn generic(reply: &Reply, code: Code) -> Result<(), Error> {
    match reply {
        Reply::Generic { code: actual } => {
            if *actual == code {
                Ok(())
            } else {
                Err(Error::Malformed)
            }
        }
        _ => Err(Error::Malformed),
    }
}
fn generic_commit(commit: &Committed, code: Code) -> Result<(), Error> {
    generic(commit.reply.as_ref().ok_or(Error::Conflict)?, code)
}
fn admitted_monitor(m: &mut Monitor) -> Result<(), Error> {
    let write = m.prepared().ok_or(Error::NotReady)?.write.clone();
    m.can_queue(&write)?;
    m.queued(&write)?;
    m.exposed(&write)?;
    m.written(&write)
}

#[test]
fn lookup_pins_original_bytes_only_for_an_unchanged_canonical_reply() -> Result<(), Error> {
    let key = mock()?;
    let record = text(b"original");
    let canonical = OwnedRecords::serialize(&[record], limits().record_bytes)?;
    let mut padded = canonical.serialized().to_vec();
    padded.resize(padded.len() + 1, 0);
    let padded_row = Row::new(
        Zone::new(key.try_clone_secret()),
        b"padded".to_vec(),
        OwnedRecords::copy(Records::new(&padded, 1)?, limits().record_bytes)?,
        None,
        2,
    )?;
    let address = RecordData {
        record_type: RecordType::A,
        data: &[192, 0, 2, 1],
        ..record
    };
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&key, b"original", 1, record)?,
            padded_row,
            recovered(&key, b"marked", 3, address)?,
        ],
        |kind| kind == RecordType::A,
    )?;
    let before = core.snapshot()?;
    let retained = core.lookup(key.view()?, b"original", Filter::NONE, 100)?;
    assert!(core::ptr::eq(
        retained.records()?.bytes(),
        before.rows()[0].records().serialized()
    ));
    let repadded = core.lookup(key.view()?, b"padded", Filter::NONE, 100)?;
    assert_eq!(repadded.records()?.bytes(), canonical.serialized());
    let marked = core.lookup(key.view()?, b"marked", Filter::NONE, 100)?;
    assert_eq!(
        marked
            .records()?
            .records()
            .iter()
            .next()
            .ok_or(Error::NotFound)??,
        RecordData {
            flags: RecordFlags::CRITICAL,
            ..address
        }
    );
    drop(before);
    let decision = batch(
        &mut core,
        &key,
        &[(b"original", &[text(b"replacement")])],
        true,
    )?;
    generic_commit(&committed(&mut core, decision)?, Code::NONE)?;
    assert_eq!(retained.records()?.bytes(), canonical.serialized());
    Ok(())
}

#[test]
fn record_projection_preserves_filtered_order_expiry_and_supplemental_nickname() -> Result<(), Error>
{
    use gnunet_namestore::fixed::{Inventory, Owner, ReadScratch, RowRef};

    let key = mock()?;
    let nickname = RecordData {
        record_type: RecordType::NICK,
        flags: RecordFlags::PRIVATE,
        expiration_time: 2000,
        ..text(b"nickname\0")
    };
    let mut txt = [text(b"first"); 9];
    txt[1].flags = RecordFlags::PRIVATE;
    txt[2].expiration_time = 90;
    txt[3].flags = RecordFlags::SHADOW.union(RecordFlags::RELATIVE_EXPIRATION);
    txt[3].expiration_time = 1200;
    let address = RecordData {
        expiration_time: 450,
        record_type: RecordType::A,
        data: &[192, 0, 2, 1],
        ..txt[0]
    };
    let floor = RecordData {
        expiration_time: 600,
        record_type: RecordType::TOMBSTONE,
        flags: RecordFlags::MAINTENANCE.union(RecordFlags::PRIVATE),
        data: &[],
    };
    let input: Vec<_> = txt.into_iter().chain([address, floor]).collect();
    let zone = Zone::new(key.try_clone_secret());
    let mut configured = limits();
    configured.records_per_set = 16;
    let core = Core::new(
        configured,
        vec![
            Row::new(
                zone,
                b"label".to_vec(),
                OwnedRecords::serialize(&input, 1024)?,
                None,
                1,
            )?,
            recovered(&key, b"@", 2, nickname)?,
        ],
        critical,
    )?;
    let selected = core.lookup(key.view()?, b"label", Filter::OMIT_PRIVATE, 100)?;
    assert_eq!(selected.expires(), 600);
    let expected: Vec<_> = [txt[0]]
        .into_iter()
        .chain(txt[3..].iter().copied())
        .chain([
            address,
            RecordData {
                expiration_time: 1300,
                flags: RecordFlags::SUPPLEMENTAL,
                ..nickname
            },
        ])
        .collect();
    let records = selected.records()?;
    assert!(records.records().iter().eq(expected.into_iter().map(Ok)));

    let mut inventory = Inventory::<2, 1024>::EMPTY;
    let mut scratch = ReadScratch::<1024, 16>::EMPTY;
    for row in core.snapshot()?.rows() {
        inventory.restore(
            RowRef {
                zone: row.zone().view()?,
                label: row.label(),
                records: row.records().view()?,
                serial: row.serial(),
                hint: row.hint(),
                withdrawal: row.withdrawal(),
            },
            &mut scratch,
        )?;
    }
    let fixed = Owner::new(&mut inventory, critical)?;
    let fixed = fixed.lookup(
        key.view()?,
        b"label",
        Filter::OMIT_PRIVATE,
        100,
        &mut scratch,
    )?;
    assert_eq!(fixed.expires, selected.expires());
    assert_eq!(fixed.records.bytes(), records.bytes());
    Ok(())
}

#[test]
fn mixed_batch_keeps_serial_order_and_reports_each_label_at_first_touch() -> Result<(), Error> {
    let own = mock()?;
    let other = mock_with(0x24)?;
    let private = RecordData {
        flags: RecordFlags::PRIVATE,
        ..text(b"private")
    };
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&own, b"shared", 3, text(b"original"))?,
            recovered(&own, b"discard", 1, private)?,
            recovered(&other, b"shared", 2, text(b"other zone"))?,
            recovered(&other, b"other", 5, text(b"unchanged"))?,
            recovered(&own, b"keep", 4, text(b"unchanged"))?,
        ],
        critical,
    )?;
    let decision = batch(
        &mut core,
        &own,
        &[
            (b"zulu", &[text(b"intermediate")]),
            (b"shared", &[text(b"intermediate")]),
            (b"discard", &[]),
            (b"able", &[text(b"inserted")]),
            (b"shared", &[text(b"final")]),
            (b"temporary", &[private]),
            (b"temporary", &[]),
            (b"zulu", &[text(b"final")]),
        ],
        true,
    )?;
    let commit = committed(&mut core, decision)?;
    generic_commit(&commit, Code::NONE)?;

    let changes = &commit.change;
    let expected = [
        (b"zulu".as_slice(), None, Some(12)),
        (b"shared", Some(3), Some(10)),
        (b"discard", Some(1), Some(8)),
        (b"able", None, Some(9)),
    ];
    assert_eq!(changes.len(), expected.len());
    for (index, &expected) in expected.iter().enumerate() {
        let change = changes.changed(index)?;
        assert!(change.zone.secret().constant_time_eq(&own));
        assert_eq!(
            (
                change.label,
                change.before.map(Row::serial),
                change.after.map(Row::serial)
            ),
            expected
        );
    }
    let serials: Vec<_> = changes.after().rows().iter().map(Row::serial).collect();
    assert_eq!(serials, [2, 4, 5, 8, 9, 10, 12]);
    for (key, label, expected) in [
        (&own, b"shared".as_slice(), b"final".as_slice()),
        (&other, b"shared", b"other zone"),
        (&own, b"keep", b"unchanged"),
        (&own, b"able", b"inserted"),
    ] {
        let result = core.lookup(key.view()?, label, Filter::NONE, 100)?;
        assert_eq!(
            result
                .records()?
                .records()
                .iter()
                .next()
                .ok_or(Error::NotFound)??
                .data,
            expected
        );
    }
    let retired = core.lookup(own.view()?, b"discard", Filter::INCLUDE_MAINTENANCE, 100)?;
    assert!(!retired.found());
    let retired = changes
        .after()
        .rows()
        .iter()
        .find(|row| row.label() == b"discard")
        .ok_or(Error::NotFound)?;
    assert_eq!(
        retired.withdrawal().map(core::num::NonZeroU64::get),
        Some(private.expiration_time)
    );
    assert!(
        !core
            .lookup(own.view()?, b"temporary", Filter::NONE, 100)?
            .found()
    );
    Ok(())
}

#[test]
fn private_withdrawal_survives_recreation_and_inventory_recovery() -> Result<(), Error> {
    let key = mock()?;
    let private = RecordData {
        flags: RecordFlags::PRIVATE.union(RecordFlags::RELATIVE_EXPIRATION),
        expiration_time: 400,
        ..text(b"original")
    };
    let replacement = RecordData {
        expiration_time: 150,
        flags: RecordFlags::PRIVATE,
        ..private
    };
    let nickname = RecordData {
        record_type: RecordType::NICK,
        flags: RecordFlags::PRIVATE,
        data: b"local zone\0",
        ..text(b"")
    };
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&key, b"gone", 1, private)?,
            recovered(&key, b"@", 2, nickname)?,
        ],
        critical,
    )?;
    let mut monitor = Monitor::new(
        &core,
        None,
        false,
        Filter::INCLUDE_MAINTENANCE,
        StreamLimits::default(),
    )?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    admitted_monitor(&mut monitor)?;
    let changes = batch(
        &mut core,
        &key,
        &[(b"gone", &[]), (b"gone", &[replacement]), (b"gone", &[])],
        true,
    )?;
    let saved = committed(&mut core, changes)?;
    generic_commit(&saved, Code::NONE)?;
    let missing = batch(&mut core, &key, &[(b"gone", &[])], true)?;
    let Decision::Immediate(reply) = missing else {
        return Err(Error::Conflict);
    };
    generic(&reply, Code::RECORD_NOT_FOUND)?;
    assert_eq!(
        core.lookup(key.view()?, b"gone", Filter::NONE, 100)?
            .records()?
            .count(),
        0
    );
    let rows = saved
        .change
        .after()
        .rows()
        .iter()
        .map(|row| {
            Row::restore(
                Zone::new(row.zone().secret().try_clone_secret()),
                row.label().to_vec(),
                OwnedRecords::copy(row.records().view()?, limits().record_bytes)?,
                None,
                row.serial(),
                row.withdrawal(),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let check = |item: Item<'_>| -> Result<(), Error> {
        let Item::Record { query, .. } = item else {
            return Err(Error::NotFound);
        };
        assert_eq!(query.label(), b"gone");
        assert!(query.expires() > 500);
        let wire = query.records()?;
        let mut records = wire.records().iter();
        let tombstone = records.next().ok_or(Error::NotFound)??;
        assert_eq!(tombstone.record_type, RecordType::TOMBSTONE);
        assert_eq!(
            tombstone.flags,
            RecordFlags::PRIVATE.union(RecordFlags::MAINTENANCE)
        );
        assert_eq!(tombstone.expiration_time, query.expires());
        assert!(records.next().is_none());
        Ok(())
    };
    monitor.offer(saved.change).map_err(|(error, _)| error)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    check(monitor.prepared().ok_or(Error::NotReady)?.item)?;
    let restarted = Core::new(limits(), rows, critical)?;
    let mut inventory = ZoneIterator::new(
        &restarted,
        1,
        None,
        Filter::INCLUDE_MAINTENANCE,
        StreamLimits::default(),
    )?;
    assert_eq!(
        inventory.prepare(&restarted, 101)?,
        StreamProgress::Prepared
    );
    check(inventory.prepared().ok_or(Error::NotReady)?.item)
}

#[test]
fn recovery_rejects_duplicate_labels_and_serials() -> Result<(), Error> {
    let own = mock()?;
    let other = mock_with(0x24)?;
    for (key, label, serial) in [(&own, b"one".as_slice(), 2), (&other, b"two", 1)] {
        let rows = vec![
            recovered(&own, b"one", 1, text(b"first"))?,
            recovered(key, label, serial, text(b"second"))?,
        ];
        assert!(matches!(
            Core::new(limits(), rows, critical),
            Err(Error::Conflict)
        ));
    }
    Ok(())
}

#[test]
fn reverse_lookup_chooses_the_lowest_matching_serial_in_its_zone() -> Result<(), Error> {
    use gnunet_gnsrecord::ZoneKeyType;

    let own = mock()?;
    let other = mock_with(0x24)?;
    let target = ZoneKey::new(ZoneKeyType::Edkey, [0x65; 32]);
    let delegation = RecordData {
        record_type: RecordType::EDKEY,
        ..text(target.key())
    };
    let mut core = Core::new(
        limits(),
        vec![
            recovered(&own, b"alpha", 4, delegation)?,
            recovered(&other, b"foreign", 1, delegation)?,
            recovered(&own, b"zulu", 2, delegation)?,
        ],
        critical,
    )?;
    assert_eq!(
        core.zone_to_name(own.view()?, target)?
            .ok_or(Error::NotFound)?
            .label(),
        b"zulu"
    );
    let decision = batch(&mut core, &own, &[(b"zulu", &[delegation])], true)?;
    generic_commit(&committed(&mut core, decision)?, Code::NONE)?;
    assert_eq!(
        core.zone_to_name(own.view()?, target)?
            .ok_or(Error::NotFound)?
            .label(),
        b"alpha"
    );
    Ok(())
}

#[test]
fn batch_replacement_preserves_the_previous_publication_floor() -> Result<(), Error> {
    let key = mock()?;
    let address = RecordData {
        expiration_time: 200,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &[192, 0, 2, 1],
    };
    let txt = RecordData {
        expiration_time: 375,
        record_type: RecordType::TXT,
        data: b"public",
        ..address
    };
    let originals = [
        address,
        RecordData {
            expiration_time: 250,
            flags: RecordFlags::SHADOW.union(RecordFlags::RELATIVE_EXPIRATION),
            ..address
        },
        txt,
        RecordData {
            expiration_time: 180,
            record_type: RecordType::AAAA,
            flags: RecordFlags::PRIVATE,
            data: &[0; 16],
        },
        RecordData {
            expiration_time: 90,
            record_type: RecordType::CNAME,
            data: &[0],
            ..address
        },
        RecordData {
            expiration_time: 130,
            record_type: RecordType::NICK,
            data: b"apex nickname\0",
            ..address
        },
        RecordData {
            expiration_time: 190,
            record_type: RecordType::SRV,
            flags: RecordFlags::MAINTENANCE,
            data: &[],
        },
        RecordData {
            expiration_time: 300,
            record_type: RecordType::TOMBSTONE,
            flags: RecordFlags::PRIVATE.union(RecordFlags::MAINTENANCE),
            data: &[],
        },
    ];
    let limits = limits();
    let row = Row::new(
        Zone::new(key.try_clone_secret()),
        b"@".to_vec(),
        OwnedRecords::serialize(&originals, limits.record_bytes)?,
        None,
        1,
    )?;
    let mut core = Core::new(limits, vec![row], critical)?;
    let private = RecordData {
        flags: RecordFlags::PRIVATE,
        ..txt
    };
    let first = batch(&mut core, &key, &[(b"@", &[private])], true)?;
    let first = committed(&mut core, first)?;
    let updated = first.change.changed(0)?.after.ok_or(Error::NotFound)?;
    let mut records = updated.records().view()?.records().iter();
    assert_eq!(records.next().ok_or(Error::NotFound)??, private);
    let floor = records.next().ok_or(Error::NotFound)??;
    assert_eq!(
        (floor.record_type, floor.expiration_time),
        (RecordType::TOMBSTONE, 350)
    );
    assert!(records.next().is_none());

    let public = RecordData {
        expiration_time: 700,
        ..address
    };
    let next = batch(
        &mut core,
        &key,
        &[(b"@", &[public]), (b"@", &[private])],
        true,
    )?;
    let next = committed(&mut core, next)?;
    assert_eq!(next.change.len(), 1);
    let change = next.change.changed(0)?;
    assert_eq!(
        change.before.ok_or(Error::NotFound)?.serial(),
        updated.serial()
    );
    let updated = change.after.ok_or(Error::NotFound)?;
    let records: Vec<_> = updated
        .records()
        .view()?
        .records()
        .iter()
        .collect::<Result<_, _>>()?;
    assert_eq!(
        records,
        [
            private,
            RecordData {
                expiration_time: 700,
                ..floor
            }
        ]
    );
    Ok(())
}

#[test]
fn maintenance_lookup_preserves_apex_nickname_through_record_replacement() -> Result<(), Error> {
    let key = mock()?;
    let mut core = Core::new(limits(), Vec::new(), critical)?;
    let nickname = RecordData {
        expiration_time: 600,
        record_type: RecordType::NICK,
        flags: RecordFlags::PRIVATE,
        data: b"test nickname\0",
    };
    let address = RecordData {
        expiration_time: 1200,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &[192, 0, 2, 1],
    };
    let decision = batch(&mut core, &key, &[(b"@", &[address, nickname])], true)?;
    generic_commit(&committed(&mut core, decision)?, Code::NONE)?;
    let normal = core.lookup(key.view()?, b"@", Filter::NONE, 100)?;
    assert_eq!(normal.records()?.count(), 1);
    let view = core.lookup(key.view()?, b"@", Filter::INCLUDE_MAINTENANCE, 100)?;
    assert_eq!(view.expires(), normal.expires());
    let mut retained = view.records()?.records().iter();
    assert_eq!(retained.next().ok_or(Error::NotFound)??, address);
    let retained = retained.next().ok_or(Error::NotFound)??;
    assert_eq!(retained, nickname);
    let remove_private =
        Filter::from_bits(Filter::INCLUDE_MAINTENANCE.bits() | Filter::OMIT_PRIVATE.bits());
    let public = core.lookup(key.view()?, b"@", remove_private, 100)?;
    assert_eq!(public.records()?.count(), 1);
    let mut cursor = ZoneIterator::new(
        &core,
        1,
        Some(key.view()?),
        Filter::INCLUDE_MAINTENANCE,
        StreamLimits::default(),
    )?;
    assert_eq!(cursor.prepare(&core, 100)?, StreamProgress::Prepared);
    let Item::Record { query, .. } = cursor.prepared().ok_or(Error::NotReady)?.item else {
        return Err(Error::Malformed);
    };
    assert_eq!(query.records()?.count(), 1);
    drop(cursor);
    let replacement = RecordData {
        data: &[192, 0, 2, 2],
        ..address
    };
    let decision = batch(&mut core, &key, &[(b"@", &[replacement, retained])], true)?;
    generic_commit(&committed(&mut core, decision)?, Code::NONE)?;
    let lookup = core.lookup(key.view()?, b"@", Filter::INCLUDE_MAINTENANCE, 100)?;
    let mut records = lookup.records()?.records().iter();
    assert_eq!(records.next().ok_or(Error::NotFound)??, replacement);
    assert_eq!(records.next().ok_or(Error::NotFound)??, nickname);
    assert!(records.next().is_none());
    Ok(())
}

#[test]
fn edit_begin_returns_original_apex_nickname_without_maintenance_records() -> Result<(), Error> {
    let key = mock()?;
    let mut core = Core::new(limits(), Vec::new(), critical)?;
    let address = RecordData {
        expiration_time: 900,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &[192, 0, 2, 1],
    };
    let nickname = RecordData {
        expiration_time: 5000,
        record_type: RecordType::NICK,
        flags: RecordFlags::from_bits_preserve(
            RecordFlags::PRIVATE.bits() | RecordFlags::RELATIVE_EXPIRATION.bits(),
        ),
        data: b"original nickname\0",
    };
    let tombstone = RecordData {
        expiration_time: 2000,
        record_type: RecordType::TOMBSTONE,
        flags: RecordFlags::from_bits_preserve(
            RecordFlags::PRIVATE.bits() | RecordFlags::MAINTENANCE.bits(),
        ),
        data: &[],
    };
    let store = batch(
        &mut core,
        &key,
        &[(b"@", &[address, nickname, tombstone])],
        true,
    )?;
    generic_commit(&committed(&mut core, store)?, Code::NONE)?;
    let edit = core.edit_begin(key.view()?, b"@", b"first editor", 100)?;
    let opened = committed(&mut core, edit)?.reply.ok_or(Error::Conflict)?;
    let Decision::Immediate(unchanged) =
        core.edit_begin(key.view()?, b"@", b"first editor", 100)?
    else {
        return Err(Error::Conflict);
    };
    for response in [opened, unchanged] {
        let Reply::Edit { code, query } = response else {
            return Err(Error::Malformed);
        };
        assert_eq!(code, Code::NONE);
        assert_eq!(query.expires(), tombstone.expiration_time);
        let mut records = query.records()?.records().iter();
        assert_eq!(records.next().ok_or(Error::NotFound)??, address);
        assert_eq!(records.next().ok_or(Error::NotFound)??, nickname);
        assert!(records.next().is_none());
    }
    Ok(())
}

#[test]
fn inventory_original_transactions_credits_hints_atomicity_and_unknown() -> Result<(), Error> {
    #[cfg(target_has_atomic = "ptr")]
    owned_records_stay_send_sync::<OwnedRecords>();
    let key = mock()?;
    let mut core = Core::new(limits(), Vec::new(), critical)?;
    let mut monitor = Monitor::new(&core, None, false, Filter::NONE, StreamLimits::default())?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    assert!(matches!(
        monitor.prepared().ok_or(Error::NotReady)?.item,
        Item::Sync
    ));
    admitted_monitor(&mut monitor)?;
    assert!(monitor.synchronized());
    let value = [192, 0, 2, 1];
    let rd = [RecordData {
        expiration_time: 1000,
        record_type: RecordType::A,
        flags: RecordFlags::from_bits_preserve(0),
        data: &value,
    }];
    let decision = batch(&mut core, &key, &[(b"MiXeD", &rd)], true)?;
    let c = committed(&mut core, decision)?;
    generic_commit(&c, Code::NONE)?;
    monitor.offer(c.change).map_err(|(e, _)| e)?;
    let actual = core.lookup(key.view()?, b"MiXeD", Filter::NONE, 100)?;
    assert!(actual.found());
    assert_eq!(actual.records()?.count(), 1);
    assert!(
        !core
            .lookup(key.view()?, b"mixed", Filter::NONE, 100)?
            .found()
    );
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    admitted_monitor(&mut monitor)?;
    assert_eq!(monitor.queued_revision(), 1);
    // One historical immutable image pins the original public record allocation.
    // A hint edit must copy neither its label nor its unchanged record payload.
    let historical = core.snapshot()?;
    let original = &historical.rows()[0];
    let original_records = original.records().view()?.bytes().as_ptr();
    let original_label = original.label().as_ptr();
    let d = core.edit_begin(key.view()?, b"MiXeD", b"editor", 100)?;
    let stage = core.staged().ok_or(Error::NotReady)?;
    assert!(core::ptr::eq(
        stage.after.rows()[0].records().view()?.bytes().as_ptr(),
        original_records
    ));
    assert!(core::ptr::eq(
        stage.after.rows()[0].label().as_ptr(),
        original_label
    ));
    assert!(original.hint().is_none());
    assert_eq!(stage.after.rows()[0].hint(), Some(b"editor".as_slice()));
    let c = committed(&mut core, d)?;
    assert!(historical.rows()[0].hint().is_none());
    match c.reply.as_ref().ok_or(Error::Conflict)? {
        Reply::Edit { code, query } => {
            assert_eq!(*code, Code::NONE);
            assert!(query.hint().is_none());
            assert_eq!(query.records()?.count(), 1);
        }
        _ => return Err(Error::Malformed),
    }
    monitor.offer(c.change).map_err(|(e, _)| e)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Idle);
    assert_eq!(
        core.lookup(key.view()?, b"MiXeD", Filter::NONE, 100)?
            .hint(),
        Some(b"editor".as_slice())
    );
    let d = core.edit_cancel(key.view()?, b"MiXeD", b"wrong", b"")?;
    let Decision::Immediate(reply) = d else {
        return Err(Error::Conflict);
    };
    generic(&reply, Code::NONE)?;
    assert!(core.staged().is_none());
    let d = core.edit_cancel(key.view()?, b"MiXeD", b"editor", b"")?;
    let c = committed(&mut core, d)?;
    monitor.offer(c.change).map_err(|(e, _)| e)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Idle);
    assert!(
        core.lookup(key.view()?, b"MiXeD", Filter::NONE, 100)?
            .hint()
            .is_none()
    );
    let mut iterator = ZoneIterator::new(
        &core,
        9,
        Some(key.view()?),
        Filter::NONE,
        StreamLimits::default(),
    )?;
    assert_eq!(iterator.prepare(&core, 100)?, StreamProgress::Prepared);
    let first = iterator.prepared().ok_or(Error::NotReady)?.write.clone();
    iterator.can_queue(&first)?;
    iterator.queued(&first)?;
    iterator.exposed(&first)?;
    iterator.written(&first)?;
    assert_eq!(iterator.prepare(&core, 100)?, StreamProgress::Prepared);
    assert!(matches!(
        iterator.prepared().ok_or(Error::NotReady)?.item,
        Item::End { request: 9 }
    ));
    let end = iterator.prepared().ok_or(Error::NotReady)?.write.clone();
    iterator.queued(&end)?;
    iterator.exposed(&end)?;
    iterator.written(&end)?;
    assert_eq!(iterator.prepare(&core, 100)?, StreamProgress::Finished);
    let atomic = batch(
        &mut core,
        &key,
        &[(b"new", &rd), (b"invalid.dot", &rd)],
        true,
    )?;
    let Decision::Immediate(reply) = atomic else {
        return Err(Error::Conflict);
    };
    generic(&reply, Code::LABEL_INVALID)?;
    assert!(!core.lookup(key.view()?, b"new", Filter::NONE, 100)?.found());
    let nonatomic = batch(
        &mut core,
        &key,
        &[(b"new", &rd), (b"invalid.dot", &rd)],
        false,
    )?;
    let c = committed(&mut core, nonatomic)?;
    generic_commit(&c, Code::LABEL_INVALID)?;
    // The transaction that adds a different label shares every unchanged byte
    // with the original snapshot, including through both intervening hint edits.
    let grown = core.snapshot()?;
    let unchanged = grown
        .rows()
        .iter()
        .find(|r| r.label() == b"MiXeD")
        .ok_or(Error::NotFound)?;
    assert!(core::ptr::eq(
        unchanged.records().view()?.bytes().as_ptr(),
        original_records
    ));
    assert!(core::ptr::eq(unchanged.label().as_ptr(), original_label));
    drop(grown);
    assert!(core.lookup(key.view()?, b"new", Filter::NONE, 100)?.found());
    monitor.offer(c.change).map_err(|(e, _)| e)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::WaitCredit);
    monitor.grant(1)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    admitted_monitor(&mut monitor)?;
    let d = batch(&mut core, &key, &[(b"MiXeD", &[])], true)?;
    let c = committed(&mut core, d)?;
    // A real record replacement installs independent immutable bytes. The old
    // snapshot still contains its original A record after the current deletion.
    if let Some(changed) = c
        .change
        .after()
        .rows()
        .iter()
        .find(|r| r.label() == b"MiXeD")
    {
        assert!(!core::ptr::eq(
            changed.records().view()?.bytes().as_ptr(),
            original_records
        ));
    }
    assert_eq!(
        historical.rows()[0]
            .records()
            .view()?
            .records()
            .iter()
            .next()
            .ok_or(Error::NotFound)??
            .data,
        &value
    );
    assert!(historical.rows()[0].hint().is_none());
    monitor.offer(c.change).map_err(|(e, _)| e)?;
    monitor.grant(1)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Prepared);
    match monitor.prepared().ok_or(Error::NotReady)?.item {
        Item::Record { query, .. } => assert_eq!(query.records()?.count(), 0),
        _ => return Err(Error::Malformed),
    }
    let draining = monitor.prepared().ok_or(Error::NotReady)?.write.clone();
    monitor.queued(&draining)?;
    monitor.stop();
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Draining);
    monitor.exposed(&draining)?;
    monitor.written(&draining)?;
    assert_eq!(monitor.prepare(&core, 100)?, StreamProgress::Stopped);
    let target = gnunet_gnsrecord::ZoneKey::new(gnunet_gnsrecord::ZoneKeyType::Edkey, [0x24; 32]);
    let delegation = [RecordData {
        expiration_time: 2000,
        record_type: RecordType::EDKEY,
        flags: RecordFlags::from_bits_preserve(0),
        data: target.key(),
    }];
    let d = batch(&mut core, &key, &[(b"child", &delegation)], true)?;
    let _c = committed(&mut core, d)?;
    assert_eq!(
        core.zone_to_name(key.view()?, target)?
            .ok_or(Error::NotReady)?
            .label(),
        b"child"
    );
    let mut old = ZoneIterator::new(&core, 9, None, Filter::NONE, StreamLimits::default())?;
    while old.prepare(&core, 100)? == StreamProgress::Advanced {}
    let write = old.prepared().ok_or(Error::NotReady)?.write.clone();
    assert!(old.queued(&first).is_err());
    let d = batch(&mut core, &key, &[(b"unknown", &rd)], true)?;
    let Decision::Prepared(t) = d else {
        return Err(Error::Conflict);
    };
    core.queued(&t)?;
    core.unknown(&t)?;
    assert!(matches!(core.snapshot(), Err(Error::OutcomeUnknown)));
    assert!(matches!(old.can_queue(&write), Err(Error::OutcomeUnknown)));
    assert!(old.source_lost().prepared);
    let fresh = Core::new(limits(), Vec::new(), critical)?;
    assert_eq!(old.prepare(&fresh, 100)?, StreamProgress::Stopped);
    let mut low = limits();
    low.retained_bytes = low.image_bytes;
    let mut low = Core::new(low, Vec::new(), critical)?;
    assert!(matches!(
        batch(&mut low, &key, &[(b"a", &rd)], true),
        Err(Error::Capacity)
    ));
    assert_eq!(low.snapshot()?.rows().len(), 0);
    assert!(low.staged().is_none());
    let _empty = Records::empty()?;
    Ok(())
}

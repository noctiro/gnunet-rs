#![expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check the route table after each admission and retirement"
)]

use super::*;
use crate::dv::routes::{MAX_ROUTE_PEERS, RouteSlot};

const fn peer(value: u8) -> PeerId {
    PeerId([value; 32])
}

fn assert_path_peers(table: &Table<'_>, expected: usize) {
    let peers: usize = table.view().0.iter().map(|(_, row)| row.path.len()).sum();
    assert_eq!(peers, expected);
    #[cfg(feature = "alloc")]
    if let Slots::Compact(storage) = &table.slots {
        assert_eq!(storage.memory().path_bytes, expected * size_of::<PeerId>());
    }
}

fn route_lifecycle(mut table: Table<'_>) -> Result<(), Error> {
    let instance = Instance::new();
    let local = peer(0);
    let target = peer(100);
    let other = peer(101);
    let short = [peer(20), target];
    let long: [PeerId; MAX_ROUTE_PEERS] = core::array::from_fn(|index| {
        if index + 1 == MAX_ROUTE_PEERS {
            target
        } else {
            peer(index as u8 + 1)
        }
    });
    let evidence = Evidence::Reverse {
        index: 0,
        source: NonZeroU64::MIN,
        stamp: 1,
    };
    let now = MonoInstant(1);
    let expiry = MonoInstant(10);
    let limit = 1;
    assert_path_peers(&table, 0);
    assert!(table.insert(&instance, limit, local, &long, expiry, evidence)?);
    assert!(table.insert(
        &instance,
        limit,
        local,
        &[peer(21), other],
        expiry,
        evidence
    )?);
    assert_path_peers(&table, MAX_ROUTE_PEERS + 2);

    let select = |table: &Table<'_>, target| {
        table
            .view()
            .select(
                &instance,
                target,
                SendPolicy::Bidirectional,
                now,
                |_| true,
                |_| true,
            )
            .ok_or(Error::NotFound)
            .map(|candidate| candidate.route().id)
    };
    let old = select(&table, target)?;
    let retained = select(&table, other)?;
    let revision = table.revision();
    assert_eq!(
        table.insert(
            &instance,
            limit,
            local,
            &[peer(22), peer(102)],
            expiry,
            evidence
        ),
        Err(Error::Capacity)
    );
    let next = instance.next.replace(NonZeroU64::MAX);
    assert_eq!(
        table.insert(&instance, limit, local, &short, expiry, evidence),
        Err(Error::Overflow)
    );
    instance.next.set(next);
    assert_eq!(table.revision(), revision);
    assert_eq!(table.current(old, now, |_| true)?.path, &long);
    assert_path_peers(&table, MAX_ROUTE_PEERS + 2);

    assert!(table.insert(&instance, limit, local, &short, MonoInstant(11), evidence)?);
    let new = select(&table, target)?;
    assert_eq!(new.index, old.index);
    assert_ne!(new, old);
    assert_ne!(table.revision(), revision);
    assert!(matches!(
        table.current(old, now, |_| true),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(table.current(new, now, |_| true)?.path, &short);
    assert_path_peers(&table, 4);

    table.advance(expiry);
    assert!(matches!(
        table.current(retained, expiry, |_| true),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(table.current(new, expiry, |_| true)?.path, &short);
    assert_path_peers(&table, 2);
    assert_eq!(table.neighbour_lost(short[0]), 1);
    assert_path_peers(&table, 0);
    assert!(matches!(
        table.current(new, expiry, |_| true),
        Err(Error::StaleGeneration)
    ));

    assert!(table.insert(&instance, limit, local, &short, MonoInstant(12), evidence)?);
    assert_ne!(select(&table, target)?, new);
    table.source_lost(NonZeroU64::MIN);
    assert_path_peers(&table, 0);
    Ok(())
}

#[test]
fn inline_paths_preserve_generation_on_refusal_and_retire_in_place() -> Result<(), Error> {
    let mut slots = [const { RouteSlot::empty() }; 2];
    route_lifecycle(Table::new(Slots::Inline(&mut slots))?)
}

#[cfg(feature = "alloc")]
#[test]
fn compact_paths_preserve_generation_on_refusal_and_release_retired_buffers() -> Result<(), Error> {
    use crate::dv::routes::CompactStorage;

    let mut slots = CompactStorage::new(2)?;
    route_lifecycle(Table::new(Slots::Compact(&mut slots))?)
}

fn check_target_order(mut table: Table<'_>) -> Result<(), Error> {
    let instance = Instance::new();
    let local = peer(0);
    let target = peer(100);
    let lower = peer(90);
    let higher = peer(110);
    let limit = 3;
    let passive = Evidence::Reverse {
        index: 0,
        source: NonZeroU64::MIN,
        stamp: 1,
    };
    let early = MonoInstant(10);
    let late = MonoInstant(20);
    for (path, until) in [
        ([peer(1), higher], early),
        ([peer(2), target], late),
        ([peer(3), target], late),
        ([peer(4), lower], early),
    ] {
        assert!(table.insert(&instance, limit, local, &path, until, passive)?);
    }
    assert!(
        table
            .view()
            .targets(MonoInstant(1), |_| true)
            .eq([higher, target, target, lower])
    );
    #[cfg(feature = "alloc")]
    if let Some(indexed) = table.view().indexed() {
        assert!(
            indexed
                .preferred(
                    &instance,
                    SendPolicy::Bidirectional,
                    MonoInstant(1),
                    |_| true,
                    |_| true
                )
                .map(|candidate| *candidate.target())
                .eq([lower, target, higher])
        );
    }
    table.advance(early);
    let pick = |table: &Table<'_>, first: Option<PeerId>| {
        table
            .view()
            .select(
                &instance,
                target,
                SendPolicy::Bidirectional,
                early,
                |_| true,
                |peer| first.is_none_or(|required| peer == required),
            )
            .map(|candidate| candidate.route().id)
            .ok_or(Error::NotFound)
    };
    let first = pick(&table, None)?;
    let second = pick(&table, Some(peer(3)))?;
    assert_eq!(first.index, 1);
    assert_eq!(second.index, 2);

    // A new equal path reuses the lowest hole, so it wins the slot-order tie
    // even though it was inserted later than the surviving alternatives.
    assert!(table.insert(&instance, limit, local, &[peer(5), target], late, passive)?);
    let reused = pick(&table, None)?;
    assert_eq!(reused.index, 0);
    for retired in [lower, higher] {
        assert!(
            table
                .view()
                .select(
                    &instance,
                    retired,
                    SendPolicy::Bidirectional,
                    early,
                    |_| true,
                    |_| true
                )
                .is_none()
        );
    }
    let confirmed = Evidence::Probe {
        serial: NonZeroU64::MIN,
        rtt: gnunet_types::Duration(1),
    };
    assert!(table.insert(&instance, limit, local, &[peer(6), target], late, confirmed)?);
    let replacement = pick(&table, None)?;
    assert_eq!(replacement.index, second.index);
    assert_ne!(replacement, second);
    #[cfg(feature = "alloc")]
    if let Some(indexed) = table.view().indexed() {
        let mut better = indexed.preferred(
            &instance,
            SendPolicy::Bidirectional,
            early,
            |_| true,
            |_| true,
        );
        assert_eq!(
            better.next().ok_or(Error::NotFound)?.route().id,
            replacement
        );
        assert!(better.next().is_none());
        let mut fallback = indexed.preferred(
            &instance,
            SendPolicy::Bidirectional,
            early,
            |_| true,
            |first_hop| first_hop != peer(6),
        );
        assert_eq!(fallback.next().ok_or(Error::NotFound)?.route().id, reused);
        assert!(fallback.next().is_none());
    }
    assert!(matches!(
        table.current(second, early, |_| true),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(table.neighbour_lost(peer(6)), 1);
    assert_eq!(pick(&table, None)?, reused);
    assert_eq!(table.current(first, early, |_| true)?.path[0], peer(2));
    Ok(())
}

#[test]
fn target_lookup_preserves_slot_ties_after_expiry_and_reuse() -> Result<(), Error> {
    let mut inline = [const { RouteSlot::empty() }; 4];
    check_target_order(Table::new(Slots::Inline(&mut inline))?)?;
    #[cfg(feature = "alloc")]
    {
        let mut compact = crate::dv::routes::CompactStorage::new(4)?;
        check_target_order(Table::new(Slots::Compact(&mut compact))?)?;
    }
    Ok(())
}

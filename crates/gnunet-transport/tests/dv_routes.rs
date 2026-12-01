//! Signed inverse-route leases are independent of later LEARN admission work.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check actual signed route admission and identity boundaries"
)]
use gnunet_crypto::EddsaPrivateKey;
use gnunet_transport::{
    PeerId,
    dv::{self, Learn, VerifiedLearn, routes::*},
};
use gnunet_types::{Duration, Error, MonoInstant};

struct Storage {
    routes: [RouteSlot; 4],
    probes: [ProbeSlot; 1],
    sources: [SourceSlot; 1],
}
impl Storage {
    fn new() -> Self {
        Self {
            routes: core::array::from_fn(|_| RouteSlot::empty()),
            probes: [ProbeSlot::empty()],
            sources: [SourceSlot::empty()],
        }
    }
    fn book<'id>(
        &mut self,
        instance: &'id Instance,
        local: PeerId,
    ) -> Result<Routes<'id, '_>, Error> {
        Routes::new(
            instance,
            local,
            &mut self.routes,
            &mut self.probes,
            &mut self.sources,
            Limits {
                probe_lifetime: Duration(100),
                route_lifetime: Duration(100),
                paths_per_target: 3,
            },
        )
    }
}
fn peer(key: &EddsaPrivateKey) -> PeerId {
    PeerId(*key.public_key().as_bytes())
}
fn signed_learn(
    local: PeerId,
    initiator: &EddsaPrivateKey,
    hops: &[&EddsaPrivateKey],
    stamp: u64,
    history: u16,
) -> Result<Vec<u8>, Error> {
    if hops.len() > dv::MAX_HOPS {
        return Err(Error::TooLarge);
    }
    let count = u16::try_from(hops.len()).map_err(|_| Error::TooLarge)?;
    let size = dv::LEARN_PREFIX + hops.len() * dv::HOP_BYTES;
    let wire_size = u16::try_from(size).map_err(|_| Error::TooLarge)?;
    let challenge = [0x5a; 32];
    let mut bytes = vec![0; size];
    bytes[..2].copy_from_slice(&wire_size.to_be_bytes());
    bytes[2..4].copy_from_slice(&dv::LEARN_TYPE.to_be_bytes());
    bytes[4..6].copy_from_slice(&count.to_be_bytes());
    bytes[6..8].copy_from_slice(&history.to_be_bytes());
    bytes[16..24].copy_from_slice(&stamp.to_be_bytes());
    bytes[24..88].copy_from_slice(
        initiator
            .sign(dv::INIT_PURPOSE, &dv::init_region(stamp, &challenge))?
            .as_bytes(),
    );
    bytes[88..120].copy_from_slice(&peer(initiator).0);
    bytes[120..152].copy_from_slice(&challenge);
    for (i, hop) in hops.iter().enumerate() {
        let previous = if i == 0 {
            peer(initiator)
        } else {
            peer(hops[i - 1])
        };
        let next = if i + 1 == hops.len() {
            local
        } else {
            peer(hops[i + 1])
        };
        let at = dv::LEARN_PREFIX + i * dv::HOP_BYTES;
        bytes[at..at + 32].copy_from_slice(&peer(hop).0);
        bytes[at + 32..at + dv::HOP_BYTES].copy_from_slice(
            hop.sign(dv::HOP_PURPOSE, &dv::hop_region(previous, next, &challenge))?
                .as_bytes(),
        );
    }
    Ok(bytes)
}
fn initial_route<'id>(
    routes: &mut Routes<'id, '_>,
    proof: VerifiedLearn<'_>,
    now: MonoInstant,
) -> Result<(SourceId<'id>, RouteId<'id>, MonoInstant), Error> {
    let target = proof.packet().initiator()?;
    let stamp = proof.packet().stamp()?;
    let Admission::Source(SourceWork::Load { source, peer }) = routes.accept(proof, true, now)?
    else {
        return Err(Error::Conflict);
    };
    assert_eq!(peer, target);
    routes.source_loaded(source, None)?;
    assert_eq!(
        routes.accept(proof, true, now)?,
        Admission::Source(SourceWork::Store {
            source,
            peer: target,
            stamp,
        })
    );
    routes.source_committed(source, stamp)?;
    assert_eq!(
        routes.accept(proof, true, now)?,
        Admission::Routes {
            changed: 1,
            freshness: Freshness::Passive,
        }
    );
    let route = routes
        .select(target, SendPolicy::Bidirectional, now, |_| true)?
        .ok_or(Error::NotFound)?;
    assert_eq!(route.freshness, Freshness::Passive);
    assert_eq!(route.rtt, None);
    Ok((source, route.id, route.until))
}

#[test]
fn renewing_a_route_reuses_its_generation_until_the_new_expiry() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([21; 32]));
    let origin = EddsaPrivateKey::from_seed([22; 32]);
    let first = EddsaPrivateKey::from_seed([23; 32]);
    let second = EddsaPrivateKey::from_seed([24; 32]);
    let first_frame = signed_learn(local, &origin, &[&first], 7, 1)?;
    let second_frame = signed_learn(local, &origin, &[&second], 7, 1)?;
    let proof = Learn::decode(&first_frame)?.verify(local, peer(&first))?;
    let replacement = Learn::decode(&second_frame)?.verify(local, peer(&second))?;
    let instance = Instance::new();
    let mut slots = [RouteSlot::empty()];
    let mut probes = [ProbeSlot::empty()];
    let mut sources = [SourceSlot::empty()];
    let mut routes = Routes::new(
        &instance,
        local,
        &mut slots,
        &mut probes,
        &mut sources,
        Limits {
            route_lifetime: Duration(100),
            ..Limits::default()
        },
    )?;
    let (_, original, first_expiry) = initial_route(&mut routes, proof, MonoInstant(1))?;
    assert_eq!(first_expiry, MonoInstant(101));
    assert!(matches!(
        routes.accept(proof, true, MonoInstant(50))?,
        Admission::Routes { changed: 1, .. }
    ));
    assert_eq!(routes.expired_probe(first_expiry)?, None);
    assert_eq!(
        routes.route(original, first_expiry)?.until,
        MonoInstant(150)
    );

    let expiry = MonoInstant(150);
    assert!(matches!(
        routes.accept(replacement, true, expiry)?,
        Admission::Routes { changed: 1, .. }
    ));
    let current = routes
        .select(peer(&origin), SendPolicy::Bidirectional, expiry, |_| true)?
        .ok_or(Error::NotFound)?;
    assert_ne!(current.id, original);
    assert_eq!(current.path, &[peer(&second), peer(&origin)]);
    assert!(matches!(
        routes.route(original, expiry),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(
        routes.expired_probe(MonoInstant(expiry.0 - 1)),
        Err(Error::TimeUncertain)
    );
    Ok(())
}

#[test]
fn reusing_an_expired_slot_keeps_the_surviving_routes_original_handle() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([31; 32]));
    let a = EddsaPrivateKey::from_seed([32; 32]);
    let b = EddsaPrivateKey::from_seed([33; 32]);
    let first = EddsaPrivateKey::from_seed([34; 32]);
    let second = EddsaPrivateKey::from_seed([35; 32]);
    let a_frame = signed_learn(local, &a, &[&first], 7, 1)?;
    let b_frame = signed_learn(local, &b, &[&second], 9, 1)?;
    let a_proof = Learn::decode(&a_frame)?.verify(local, peer(&first))?;
    let b_proof = Learn::decode(&b_frame)?.verify(local, peer(&second))?;
    let instance = Instance::new();
    let mut slots = [RouteSlot::empty(), RouteSlot::empty()];
    let mut probes = [ProbeSlot::empty()];
    let mut sources = [SourceSlot::empty(), SourceSlot::empty()];
    let mut routes = Routes::new(
        &instance,
        local,
        &mut slots,
        &mut probes,
        &mut sources,
        Limits {
            route_lifetime: Duration(100),
            ..Limits::default()
        },
    )?;
    let (_, original_a, expiry) = initial_route(&mut routes, a_proof, MonoInstant(1))?;
    let (_, original_b, _) = initial_route(&mut routes, b_proof, MonoInstant(10))?;

    assert_eq!(
        routes.route(original_b, expiry)?.path,
        &[peer(&second), peer(&b)]
    );
    assert!(routes.targets().eq([peer(&b)]));
    assert!(matches!(
        routes.accept(a_proof, true, expiry)?,
        Admission::Routes { changed: 1, .. }
    ));
    let new_a = routes
        .select(peer(&a), SendPolicy::Bidirectional, expiry, |_| true)?
        .ok_or(Error::NotFound)?
        .id;
    assert_ne!(new_a, original_a);
    assert!(matches!(
        routes.route(original_a, expiry),
        Err(Error::StaleGeneration)
    ));

    assert_eq!(routes.neighbour_lost(peer(&second)), 1);
    assert!(routes.targets().eq([peer(&a)]));
    assert!(matches!(
        routes.route(original_b, expiry),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(routes.route(new_a, expiry)?.path, &[peer(&first), peer(&a)]);
    Ok(())
}

#[test]
fn an_expired_probe_remains_due_until_retired_and_cannot_alias_its_replacement() -> Result<(), Error>
{
    let instance = Instance::new();
    let mut slots = [RouteSlot::empty()];
    let mut probes = [ProbeSlot::empty(), ProbeSlot::empty()];
    let mut sources = [SourceSlot::empty()];
    let mut routes = Routes::new(
        &instance,
        PeerId([1; 32]),
        &mut slots,
        &mut probes,
        &mut sources,
        Limits {
            probe_lifetime: Duration(10),
            ..Limits::default()
        },
    )?;
    let first = routes.begin_probe([2; 32], 1, MonoInstant(1))?;
    let pending = routes.begin_probe([3; 32], 2, MonoInstant(3))?;
    routes.retire_probe(first)?;
    assert_eq!(routes.expired_probe(MonoInstant(11))?, None);
    assert_eq!(routes.expired_probe(MonoInstant(12))?, None);
    assert_eq!(routes.expired_probe(MonoInstant(13))?, Some(pending));
    assert_eq!(routes.expired_probe(MonoInstant(14))?, Some(pending));
    routes.retire_probe(pending)?;

    let replacement = routes.begin_probe([4; 32], 3, MonoInstant(14))?;
    assert_eq!(
        routes.probe_written(first, MonoInstant(14)),
        Err(Error::StaleGeneration)
    );
    assert_eq!(routes.retire_probe(first), Err(Error::StaleGeneration));
    routes.probe_written(replacement, MonoInstant(14))?;
    assert_eq!(routes.expired_probe(MonoInstant(23))?, None);
    assert_eq!(routes.expired_probe(MonoInstant(24))?, Some(replacement));
    Ok(())
}

#[test]
fn full_target_replaces_only_a_worse_path_without_touching_other_targets() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([27; 32]));
    let origin = EddsaPrivateKey::from_seed([28; 32]);
    let first = EddsaPrivateKey::from_seed([29; 32]);
    let second = EddsaPrivateKey::from_seed([30; 32]);
    let target = peer(&origin);
    let longer = signed_learn(local, &origin, &[&first, &second], 7, 3)?;
    let shorter = signed_learn(local, &origin, &[&first], 7, 1)?;
    let equal = signed_learn(local, &origin, &[&second], 7, 1)?;
    let longer = Learn::decode(&longer)?.verify(local, peer(&second))?;
    let shorter = Learn::decode(&shorter)?.verify(local, peer(&first))?;
    let equal = Learn::decode(&equal)?.verify(local, peer(&second))?;
    let instance = Instance::new();
    let mut slots = [RouteSlot::empty(), RouteSlot::empty()];
    let mut probes = [ProbeSlot::empty()];
    let mut sources = [SourceSlot::empty()];
    let mut routes = Routes::new(
        &instance,
        local,
        &mut slots,
        &mut probes,
        &mut sources,
        Limits {
            paths_per_target: 1,
            ..Limits::default()
        },
    )?;
    let now = MonoInstant(1);
    let Admission::Source(SourceWork::Load { source, .. }) = routes.accept(longer, true, now)?
    else {
        return Err(Error::Conflict);
    };
    routes.source_loaded(source, Some(7))?;
    assert!(matches!(
        routes.accept(longer, true, now)?,
        Admission::Routes { changed: 2, .. }
    ));
    let other = routes
        .best(peer(&first), false, now, |_| true)?
        .ok_or(Error::NotFound)?
        .id;
    let old = routes
        .best(target, false, now, |_| true)?
        .ok_or(Error::NotFound)?
        .id;
    assert!(matches!(
        routes.accept(shorter, true, now)?,
        Admission::Routes { changed: 1, .. }
    ));
    assert!(matches!(
        routes.accept(equal, true, now)?,
        Admission::Routes { changed: 0, .. }
    ));
    assert!(matches!(
        routes.route(old, now),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(
        routes.route(other, now)?.path,
        &[peer(&second), peer(&first)]
    );
    assert_eq!(
        routes
            .best(target, false, now, |_| true)?
            .ok_or(Error::NotFound)?
            .path,
        &[peer(&first), target]
    );
    Ok(())
}

#[test]
fn a_route_view_preserves_alternative_order_and_changes_on_real_lease_updates() -> Result<(), Error>
{
    let local = peer(&EddsaPrivateKey::from_seed([36; 32]));
    let origin = EddsaPrivateKey::from_seed([37; 32]);
    let first = EddsaPrivateKey::from_seed([38; 32]);
    let second = EddsaPrivateKey::from_seed([39; 32]);
    let target = peer(&origin);
    let first_hop = peer(&first);
    let second_hop = peer(&second);
    let first_frame = signed_learn(local, &origin, &[&first], 11, 1)?;
    let second_frame = signed_learn(local, &origin, &[&second], 11, 1)?;
    let first_proof = Learn::decode(&first_frame)?.verify(local, first_hop)?;
    let second_proof = Learn::decode(&second_frame)?.verify(local, second_hop)?;
    let instance = Instance::new();
    let mut storage = Storage::new();
    let mut other_storage = Storage::new();
    let mut routes = storage.book(&instance, local)?;
    let mut other = other_storage.book(&instance, local)?;
    let now = MonoInstant(1);
    let empty = routes.view(now)?.revision().ok_or(Error::Conflict)?;
    assert_ne!(other.view(now)?.revision(), Some(empty));

    let (source, original, expiry) = initial_route(&mut routes, first_proof, now)?;
    let first_revision = routes.view(now)?.revision().ok_or(Error::Conflict)?;
    assert_ne!(first_revision, empty);
    assert!(matches!(
        routes.accept(first_proof, true, now)?,
        Admission::Routes { changed: 1, .. }
    ));
    assert_eq!(routes.view(now)?.revision(), Some(first_revision));
    assert!(matches!(
        routes.accept(second_proof, true, now)?,
        Admission::Routes { changed: 1, .. }
    ));

    let candidates = routes.view(MonoInstant(2))?;
    let added = candidates.revision().ok_or(Error::Conflict)?;
    assert_ne!(added, first_revision);
    let selected = candidates
        .candidates(SendPolicy::Bidirectional, |_| true)
        .filter(|candidate| candidate.target() == &target)
        .min_by(|a, b| a.cmp_preference(b))
        .ok_or(Error::NotFound)?
        .route();
    assert_eq!(selected.id, original);
    let fallback = candidates
        .candidates(SendPolicy::Bidirectional, |peer| peer == second_hop)
        .next()
        .ok_or(Error::NotFound)?
        .route();
    assert_eq!(fallback.path, &[second_hop, target]);
    assert_ne!(fallback.id, original);
    assert_eq!(
        candidates
            .select(target, SendPolicy::Bidirectional, |peer| peer == second_hop)
            .ok_or(Error::NotFound)?
            .id,
        fallback.id
    );
    assert!(
        candidates
            .candidates(SendPolicy::Confirmed, |_| true)
            .next()
            .is_none()
    );

    let renew = MonoInstant(20);
    assert_eq!(routes.view(renew)?.revision(), Some(added));
    assert!(matches!(
        routes.accept(first_proof, true, renew)?,
        Admission::Routes { changed: 1, .. }
    ));
    let renewed = routes.view(renew)?.revision().ok_or(Error::Conflict)?;
    assert_ne!(renewed, added);
    let after_expiry = routes.view(expiry)?;
    let expired = after_expiry.revision().ok_or(Error::Conflict)?;
    assert_ne!(expired, renewed);
    assert!(
        after_expiry
            .candidates(SendPolicy::Bidirectional, |_| true)
            .map(|candidate| candidate.route().id)
            .eq([original])
    );
    routes.source_lost(source)?;
    let retired = routes.view(expiry)?;
    assert_ne!(retired.revision(), Some(expired));
    assert!(retired.targets().next().is_none());
    Ok(())
}

#[test]
fn pending_and_committed_refresh_preserve_the_original_route_until_new_accept() -> Result<(), Error>
{
    let local = peer(&EddsaPrivateKey::from_seed([1; 32]));
    let initiator = EddsaPrivateKey::from_seed([2; 32]);
    let hop = EddsaPrivateKey::from_seed([3; 32]);
    let target = peer(&initiator);
    let old = signed_learn(local, &initiator, &[&hop], 10, 1)?;
    let newer = signed_learn(local, &initiator, &[&hop], 11, 1)?;
    let old = Learn::decode(&old)?.verify(local, peer(&hop))?;
    let newer = Learn::decode(&newer)?.verify(local, peer(&hop))?;
    let instance = Instance::new();
    let mut storage = Storage::new();
    let mut routes = storage.book(&instance, local)?;
    let (source, original, until) = initial_route(&mut routes, old, MonoInstant(1))?;
    let original_revision = routes.view(MonoInstant(1))?.revision();
    assert_eq!(until, MonoInstant(101));
    assert_eq!(
        routes.accept(newer, true, MonoInstant(20))?,
        Admission::Source(SourceWork::Store {
            source,
            peer: target,
            stamp: 11,
        })
    );
    for proof in [old, newer] {
        assert_eq!(
            routes.accept(proof, true, MonoInstant(21))?,
            Admission::Pending
        );
    }
    {
        let route = routes.select_id(
            original,
            target,
            SendPolicy::Bidirectional,
            MonoInstant(22),
            |_| true,
        )?;
        assert_eq!(route.id, original);
        assert_eq!(route.until, until);
        assert_eq!(route.path, &[peer(&hop), target]);
        assert_eq!(route.freshness, Freshness::Passive);
        assert_eq!(route.rtt, None);
    }
    assert!(
        routes
            .select(target, SendPolicy::Bidirectional, MonoInstant(22), |_| {
                false
            })?
            .is_none()
    );
    assert!(
        routes
            .select(target, SendPolicy::Confirmed, MonoInstant(22), |_| true)?
            .is_none()
    );
    routes.source_committed(source, 11)?;
    assert_eq!(routes.view(MonoInstant(23))?.revision(), original_revision);
    assert_eq!(routes.route(original, MonoInstant(23))?.until, until);
    assert_eq!(
        routes.accept(old, true, MonoInstant(24)),
        Err(Error::Replay)
    );
    assert_eq!(routes.route(original, MonoInstant(24))?.until, until);
    assert_eq!(
        routes.accept(newer, true, MonoInstant(25))?,
        Admission::Routes {
            changed: 1,
            freshness: Freshness::Passive,
        }
    );
    let current = routes
        .select(target, SendPolicy::Bidirectional, MonoInstant(25), |_| true)?
        .ok_or(Error::NotFound)?;
    assert_ne!(current.id, original);
    assert_eq!(current.until, MonoInstant(125));
    assert_eq!(current.freshness, Freshness::Passive);
    assert_eq!(current.rtt, None);
    assert!(matches!(
        routes.route(original, MonoInstant(26)),
        Err(Error::StaleGeneration)
    ));
    Ok(())
}

#[test]
fn a_failed_new_candidate_does_not_refresh_or_replace_the_old_lease() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([4; 32]));
    let initiator = EddsaPrivateKey::from_seed([5; 32]);
    let old_hop = EddsaPrivateKey::from_seed([6; 32]);
    let looping_hop = EddsaPrivateKey::from_seed([7; 32]);
    let old = signed_learn(local, &initiator, &[&old_hop], 10, 1)?;
    // Both hop signatures are real. Repeated path peers are a separate route
    // semantic failure, checked only after the actual admission floor barrier.
    let looping = signed_learn(local, &initiator, &[&looping_hop, &looping_hop], 11, 3)?;
    let old = Learn::decode(&old)?.verify(local, peer(&old_hop))?;
    let looping = Learn::decode(&looping)?.verify(local, peer(&looping_hop))?;
    let instance = Instance::new();
    let mut storage = Storage::new();
    let mut routes = storage.book(&instance, local)?;
    let (source, original, until) = initial_route(&mut routes, old, MonoInstant(1))?;
    assert!(matches!(
        routes.accept(looping, true, MonoInstant(20))?,
        Admission::Source(SourceWork::Store { stamp: 11, .. })
    ));
    assert_eq!(
        routes.source_committed(source, 12),
        Err(Error::StaleGeneration)
    );
    assert_eq!(routes.route(original, MonoInstant(21))?.until, until);
    routes.source_committed(source, 11)?;
    assert_eq!(
        routes.accept(looping, true, MonoInstant(22)),
        Err(Error::Malformed)
    );
    let current = routes
        .select(
            peer(&initiator),
            SendPolicy::Bidirectional,
            MonoInstant(23),
            |_| true,
        )?
        .ok_or(Error::NotFound)?;
    assert_eq!(current.id, original);
    assert_eq!(current.path, &[peer(&old_hop), peer(&initiator)]);
    assert_eq!(current.until, until);
    assert_eq!(current.freshness, Freshness::Passive);
    assert_eq!(current.rtt, None);
    assert_eq!(
        routes.accept(old, true, MonoInstant(24)),
        Err(Error::Replay)
    );
    Ok(())
}

#[test]
fn source_loss_and_slot_reuse_cannot_revive_old_routes_or_receipts() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([8; 32]));
    let initiator = EddsaPrivateKey::from_seed([9; 32]);
    let hop = EddsaPrivateKey::from_seed([10; 32]);
    let bytes = signed_learn(local, &initiator, &[&hop], 10, 1)?;
    let proof = Learn::decode(&bytes)?.verify(local, peer(&hop))?;
    let instance = Instance::new();
    let mut storage = Storage::new();
    let mut routes = storage.book(&instance, local)?;
    let (old_source, original, _) = initial_route(&mut routes, proof, MonoInstant(1))?;
    routes.source_lost(old_source)?;
    assert!(matches!(
        routes.route(original, MonoInstant(20)),
        Err(Error::StaleGeneration)
    ));
    let Admission::Source(SourceWork::Load { source, .. }) =
        routes.accept(proof, true, MonoInstant(21))?
    else {
        return Err(Error::Conflict);
    };
    assert_ne!(source, old_source);
    assert_eq!(
        routes.source_loaded(old_source, Some(10)),
        Err(Error::StaleGeneration)
    );
    assert_eq!(
        routes.source_committed(old_source, 10),
        Err(Error::StaleGeneration)
    );
    routes.source_loaded(source, Some(10))?;
    assert!(matches!(
        routes.accept(proof, true, MonoInstant(22))?,
        Admission::Routes { changed: 1, .. }
    ));
    let current = routes
        .select(
            peer(&initiator),
            SendPolicy::Bidirectional,
            MonoInstant(23),
            |_| true,
        )?
        .ok_or(Error::NotFound)?;
    assert_ne!(current.id, original);
    let current = current.id;
    assert_eq!(routes.source_lost(old_source), Err(Error::StaleGeneration));
    assert!(matches!(
        routes.route(original, MonoInstant(24)),
        Err(Error::StaleGeneration)
    ));
    assert_eq!(
        routes.route(current, MonoInstant(24))?.until,
        MonoInstant(122)
    );
    Ok(())
}

#[test]
fn pending_and_committed_watermarks_cannot_extend_an_installed_route_expiry() -> Result<(), Error> {
    let local = peer(&EddsaPrivateKey::from_seed([11; 32]));
    let initiator = EddsaPrivateKey::from_seed([12; 32]);
    let hop = EddsaPrivateKey::from_seed([13; 32]);
    let old = signed_learn(local, &initiator, &[&hop], 10, 1)?;
    let newer = signed_learn(local, &initiator, &[&hop], 11, 1)?;
    let newest = signed_learn(local, &initiator, &[&hop], 12, 1)?;
    let old = Learn::decode(&old)?.verify(local, peer(&hop))?;
    let newer = Learn::decode(&newer)?.verify(local, peer(&hop))?;
    let newest = Learn::decode(&newest)?.verify(local, peer(&hop))?;
    let target = peer(&initiator);
    let instance = Instance::new();
    let mut storage = Storage::new();
    let mut routes = storage.book(&instance, local)?;
    let (source, original, _) = initial_route(&mut routes, old, MonoInstant(1))?;
    assert!(matches!(
        routes.accept(newer, true, MonoInstant(20))?,
        Admission::Source(SourceWork::Store { stamp: 11, .. })
    ));
    assert_eq!(
        routes.route(original, MonoInstant(100))?.until,
        MonoInstant(101)
    );
    assert!(
        routes
            .select(target, SendPolicy::Bidirectional, MonoInstant(101), |_| {
                true
            })?
            .is_none()
    );
    routes.source_committed(source, 11)?;
    assert!(matches!(
        routes.route(original, MonoInstant(102)),
        Err(Error::StaleGeneration)
    ));
    assert!(matches!(
        routes.accept(newer, true, MonoInstant(103))?,
        Admission::Routes { changed: 1, .. }
    ));
    let current = routes
        .select(target, SendPolicy::Bidirectional, MonoInstant(104), |_| {
            true
        })?
        .ok_or(Error::NotFound)?
        .id;
    assert!(matches!(
        routes.accept(newest, true, MonoInstant(110))?,
        Admission::Source(SourceWork::Store { stamp: 12, .. })
    ));
    routes.source_committed(source, 12)?;
    assert_eq!(
        routes.route(current, MonoInstant(202))?.until,
        MonoInstant(203)
    );
    assert!(
        routes
            .select(target, SendPolicy::Bidirectional, MonoInstant(203), |_| {
                true
            })?
            .is_none()
    );
    Ok(())
}

//! Real purpose7 HELLO and purpose6 path proofs; no peer connection is invented.
use super::*;
use gnunet_pils::{Action, HelloLimits, MasterKey, Profile, Service};
use gnunet_wire::official::{
    dht::{PATH_ELEMENT_LEN, Path as WirePath, ipc::RequestId},
    pils,
};

fn sample(elapsed: u64, absolute: u64) -> crate::time::Sample {
    crate::time::Sample {
        monotonic: MonoInstant(elapsed),
        absolute: AbsoluteTime::from_micros(absolute),
        revision: 0,
    }
}

#[test]
fn alternate_first_hops_survive_refresh_and_candidate_expiry() -> Result<()> {
    let candidate = |first, via, expires| Candidate {
        path: vec![[1; 32], [first; 32], [via; 32], [9; 32]],
        expires: AbsoluteTime::from_micros(expires),
        attempted: false,
    };
    let mut paths = Paths::new();
    let mut clock = Freshness::new(sample(0, 0));
    paths.insert(candidate(2, 5, 100), 10, &clock);
    paths.insert(candidate(3, 5, 30), 11, &clock);
    paths.insert(candidate(4, 5, 70), 12, &clock);
    clock.observe(sample(1, 1))?;
    paths.insert(candidate(2, 6, 80), 13, &clock);
    let limit = MonoInstant(72);
    let mut expired = 0;
    let (first, refreshed, deadline) = paths
        .next_after(0, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(refreshed.path, [[1; 32], [2; 32], [6; 32], [9; 32]]);
    assert_eq!(deadline, limit);
    assert_eq!(
        paths.entries[first].as_ref().map(|(_, source)| *source),
        Some(13)
    );
    let (second, alternate, deadline) = paths
        .next_after(first + 1, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(alternate.path[1], [3; 32]);
    assert_eq!(deadline, MonoInstant(30));
    assert_eq!(
        paths.entries[second].as_ref().map(|(_, source)| *source),
        Some(11)
    );
    // The path expires at the same elapsed deadline even if no scan took
    // place between the clock rollback and arrival at that deadline.
    clock.observe(sample(30, 0))?;
    let (third, alternate, _) = paths
        .next_after(first + 1, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(alternate.path[1], [4; 32]);
    assert_eq!(
        paths.entries[third].as_ref().map(|(_, source)| *source),
        Some(12)
    );
    let (attempted, _) = paths.entries[first].as_mut().ok_or(Fault::NotReady)?;
    attempted.attempted = true;
    paths.insert(candidate(2, 6, 90), 15, &clock);
    paths.insert(candidate(7, 8, 60), 14, &clock);
    let (next, alternative, _) = paths
        .next_after(0, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(next, second);
    assert_eq!(alternative.path[1], [7; 32]);
    let (retry, previous, _) = paths
        .next_after(PATHS_PER_GET, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(retry, first + PATHS_PER_GET);
    assert_eq!(previous.path[1], [2; 32]);
    assert_eq!(expired, 1);
    assert_eq!(
        paths.entries[second].as_ref().map(|(_, source)| *source),
        Some(14)
    );
    assert_eq!(
        paths.entries[first].as_ref().map(|(_, source)| *source),
        Some(15)
    );
    assert_eq!(
        paths.entries[third].as_ref().map(|(_, source)| *source),
        Some(12)
    );
    Ok(())
}

#[test]
fn an_exact_path_keeps_its_strongest_verified_lease() -> Result<()> {
    let candidate = |expires| Candidate {
        path: vec![[1; 32], [2; 32], [9; 32]],
        expires: AbsoluteTime::from_micros(expires),
        attempted: false,
    };
    let mut paths = Paths::new();
    let mut clock = Freshness::new(sample(0, 0));
    let limit = MonoInstant(200);
    let mut expired = 0;

    paths.insert(candidate(100), 10, &clock);
    let (first, _, _) = paths
        .next_after(0, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    let (selected, _) = paths.entries[first].as_mut().ok_or(Fault::NotReady)?;
    selected.attempted = true;

    paths.insert(candidate(30), 11, &clock);
    clock.observe(sample(30, 0))?;
    let (retry, _, deadline) = paths
        .next_after(0, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(retry, first + PATHS_PER_GET);
    assert_eq!(deadline, MonoInstant(100));
    assert_eq!(
        paths.entries[first].as_ref().map(|(_, source)| *source),
        Some(10)
    );

    paths.insert(candidate(120), 12, &clock);
    paths.insert(candidate(120), 13, &clock);
    clock.observe(sample(100, 0))?;
    let (retry, _, deadline) = paths
        .next_after(0, &clock, limit, &mut expired)
        .ok_or(Fault::NotReady)?;
    assert_eq!(retry, first + PATHS_PER_GET);
    assert_eq!(deadline, MonoInstant(120));
    assert_eq!(
        paths.entries[first].as_ref().map(|(_, source)| *source),
        Some(12)
    );
    assert_eq!(expired, 0);

    clock.observe(sample(120, 0))?;
    assert!(paths.next_after(0, &clock, limit, &mut expired).is_none());
    assert_eq!(expired, 1);
    Ok(())
}

#[test]
fn nonempty_hello_and_recorded_path_use_selected_signature_profile() -> Result<()> {
    let now = 1_000;
    let expiration = now + 1_000_000;
    let local = [0x41; 32];
    for profile in [Profile::Reference029, Profile::ReferenceDeterministic] {
        let mut service = Service::<4096>::new(
            MasterKey::from_seed([0x65; 32]),
            profile,
            now,
            HelloLimits {
                maximum_input_bytes: 4096,
                maximum_address_bytes: 2048,
                maximum_addresses: 16,
            },
        )?;
        let initial = pils::PeerUpdate::decode(service.announcement())?;
        let mut block = initial.block.to_vec();
        block.extend_from_slice(b"tcp://127.0.0.1:1234\0");
        let mut input = vec![0; block.len() + 8];
        let length = pils::Request::Feed { block: &block }.encode(&mut input)?;
        let mut scratch = [0; 2048];
        let mut output = [0; 104];
        assert!(matches!(
            service.receive(&input[..length], &mut scratch, now, &mut output)?,
            Action::Broadcast { .. }
        ));
        let update = pils::PeerUpdate::decode(service.announcement())?;
        let expected = *service.identity().public_key().as_bytes();
        let region = gnunet_dht::path::region(
            &gnunet_hash::hash512(update.block),
            expiration,
            &[0; 32],
            &local,
        );
        let signature = service.identity().sign(&region)?;
        let mut recorded = [0; 96];
        recorded[..64].copy_from_slice(signature.as_bytes());
        recorded[64..].copy_from_slice(&expected);
        let key = [0; 64];
        let result = dht::ipc::ResultMessage {
            block_type: HELLO,
            options: RECORD_ROUTE,
            put_path: WirePath::empty(),
            get_path: WirePath::new(&recorded)?,
            id: RequestId([0x19; 8]),
            expiration: AbsoluteTime::from_micros(expiration),
            key: &key,
            truncated_peer: None,
            payload: update.block,
        };
        let mut workspace = Workspace::default();
        let at_start = sample(100, now);
        let mut clock = Freshness::new(at_start);
        let candidate = validate(
            result,
            expected,
            local,
            &clock,
            16,
            profile.hello(),
            &mut workspace,
        )?;
        assert_eq!(candidate.path, [local, expected]);
        assert_eq!(candidate.expires, result.expiration);
        let wrong = match profile {
            Profile::Reference029 => SignatureProfile::DeterministicPidDerivation,
            _ => SignatureProfile::Gnunet029,
        };
        assert_eq!(
            validate(result, expected, local, &clock, 16, wrong, &mut workspace).err(),
            Some(Fault::Authentication)
        );
        let mut changed_recipient = local;
        changed_recipient[0] ^= 1;
        assert_eq!(
            validate(
                result,
                expected,
                changed_recipient,
                &clock,
                16,
                profile.hello(),
                &mut workspace
            )
            .err(),
            Some(Fault::Authentication)
        );

        // The original proof remains cryptographically correct. The live GET
        // remembers its age without retaining a candidate or the old IPC epoch.
        let replayed_at = sample(at_start.monotonic.0 + (expiration - now), now - 1);
        clock.observe(replayed_at)?;
        assert_eq!(
            validate(
                result,
                expected,
                local,
                &clock,
                16,
                profile.hello(),
                &mut workspace
            )
            .err(),
            Some(Fault::Stale)
        );

        let later = expiration + 500;
        let region =
            gnunet_dht::path::region(&gnunet_hash::hash512(update.block), later, &[0; 32], &local);
        let mut renewal = recorded;
        renewal[..64].copy_from_slice(service.identity().sign(&region)?.as_bytes());
        let renewed = dht::ipc::ResultMessage {
            get_path: WirePath::new(&renewal)?,
            expiration: AbsoluteTime::from_micros(later),
            ..result
        };
        let refreshed = validate(
            renewed,
            expected,
            local,
            &clock,
            16,
            profile.hello(),
            &mut workspace,
        )?;
        let proof_limit = MonoInstant(replayed_at.monotonic.0 + 500);
        assert_eq!(
            clock.deadline(refreshed.expires, MonoInstant(u64::MAX)),
            Some(proof_limit)
        );
        let new_clock = Freshness::new(replayed_at);
        assert!(
            validate(
                renewed,
                expected,
                local,
                &new_clock,
                16,
                profile.hello(),
                &mut workspace
            )
            .is_ok()
        );
    }
    Ok(())
}

#[test]
fn an_abandoned_clock_jump_does_not_poison_later_gets() -> Result<()> {
    let mut opening = Freshness::new(sample(10, 100));
    let expiration = AbsoluteTime::from_micros(500);
    let limit = MonoInstant(1_000);
    assert_eq!(opening.deadline(expiration, limit), Some(MonoInstant(410)));
    opening.observe(sample(20, 1_000))?;
    let corrected = sample(30, 120);
    opening.observe(corrected)?;
    assert_eq!(opening.deadline(expiration, limit), None);
    assert_eq!(
        Freshness::new(corrected).deadline(expiration, limit),
        Some(MonoInstant(410))
    );
    assert_eq!(opening.deadline(AbsoluteTime::NEVER, limit), Some(limit));
    Ok(())
}

#[test]
fn recorded_route_limits_the_loop_erased_result_and_releases_discarded_backing() -> Result<()> {
    let get_entries = [
        [4; PATH_ELEMENT_LEN],
        [3; PATH_ELEMENT_LEN],
        [2; PATH_ELEMENT_LEN],
    ];
    let put_entries = [
        [6; PATH_ELEMENT_LEN],
        [5; PATH_ELEMENT_LEN],
        [3; PATH_ELEMENT_LEN],
    ];
    let get = WirePath::new(get_entries.as_flattened())?;
    let put = WirePath::new(put_entries.as_flattened())?;
    let route = recorded_route([1; 32], [6; 32], 5, get, put)?;
    assert_eq!(route, [[1; 32], [2; 32], [3; 32], [5; 32], [6; 32]]);
    assert_eq!(route.capacity(), route.len());
    assert_eq!(
        recorded_route([1; 32], [6; 32], 4, get, put),
        Err(Fault::Authentication)
    );
    Ok(())
}

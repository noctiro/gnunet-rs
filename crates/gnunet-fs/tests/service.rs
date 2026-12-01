//! Pure FS service leases and official result bytes over bounded caller storage.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Fallible owner tests assert exact wire output, no partial state and original lease lifetime"
)]
use gnunet_crypto::hash512;
use gnunet_fs::service::*;
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    datastore::Data,
    fs::{BlockType, ClientPut, Response, SEARCH_CONTINUED, SEARCH_LOOPBACK_ONLY, Search},
};
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn search(query: [u8; 64], kind: BlockType, options: u32) -> Search<'static> {
    Search {
        options,
        block_type: kind,
        anonymity: 1,
        target: [0; 32],
        query,
        seen: &[],
    }
}
fn data<'a>(key: &'a [u8; 64], kind: u32, uid: u64, value: &'a [u8]) -> Data<'a> {
    Data {
        reservation: 0,
        kind,
        priority: 1,
        anonymity: 1,
        replication: 0,
        uid,
        expiration: AbsoluteTime::UNIX_EPOCH,
        key,
        value,
    }
}
fn reply<'id>(value: LocalResult<'id>) -> Result<PreparedReply<'id>, Error> {
    match value {
        LocalResult::Reply(reply) => Ok(reply),
        _ => Err(Error::InvalidInput),
    }
}
fn skip<'id>(value: LocalResult<'id>) -> Result<Advance<'id>, Error> {
    match value {
        LocalResult::Skip(advance) => Ok(advance),
        _ => Err(Error::InvalidInput),
    }
}
#[test]
fn continued_assembly_output_admission_and_disconnect_keep_original_authority() -> TestResult {
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 1];
    #[cfg(not(feature = "alloc"))]
    let mut hashes_a = [[0; 64]; 2];
    #[cfg(not(feature = "alloc"))]
    let mut hashes_b = [[0; 64]; 2];
    #[cfg(not(feature = "alloc"))]
    let mut slots = [QuerySlot::new(&mut hashes_a), QuerySlot::new(&mut hashes_b)];
    #[cfg(feature = "alloc")]
    let mut slots = [const { QuerySlot::lazy(2) }; 2];
    let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
    let client = core.connect()?;
    let a = b"first encrypted body";
    let b = b"second encrypted body";
    let ka = hash512(a);
    let kb = hash512(b);
    let initial = [3; 64];
    let mut full = [4; 128];
    full[64..].fill(5);
    let final_seen = [2; 64];
    let first = core.admit(
        client,
        Search {
            seen: &initial,
            ..search(ka, BlockType::ANY, SEARCH_CONTINUED)
        },
    )?;
    assert!(first.assembling && !first.merged);
    assert!(core.next_local()?.is_none());
    assert!(matches!(
        core.admit(
            client,
            Search {
                seen: &full,
                ..search(ka, BlockType::ANY, SEARCH_CONTINUED)
            }
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(core.seen(first.query)?, &[initial]);
    let second = core.admit(client, search(kb, BlockType::DBLOCK, 0))?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.query_id(), second.query);
    assert_eq!(lookup.block_type(), BlockType::ANY);
    let mut output = [0xa5; 128];
    let candidate =
        reply(core.prepare_local(lookup, data(&kb, 1, 10, b), AbsoluteTime::UNIX_EPOCH)?)?;
    assert_eq!(candidate.encode(b, &mut output[..4]), Err(Error::Capacity));
    assert_eq!(output, [0xa5; 128]);
    assert!(core.next_local()?.is_none());
    let bad_key = [0; 64];
    let advance =
        skip(core.prepare_local(lookup, data(&bad_key, 1, 10, b), AbsoluteTime::UNIX_EPOCH)?)?;
    assert_eq!(advance.reason(), SkipReason::Invalid(Error::Authentication));
    assert!(core.next_local()?.is_none());
    core.skip(advance)?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.next_uid(), 11);
    let prepared =
        reply(core.prepare_local(lookup, data(&kb, 1, 11, b), AbsoluteTime::UNIX_EPOCH)?)?;
    let length = prepared.encode(b, &mut output)?;
    assert!(!core.completed(second.query)?);
    assert!(core.commit_reply(prepared)?);
    assert!(matches!(core.commit_reply(prepared), Err(Error::Stale)));
    assert!(
        matches!(Response::decode(&output[..length])?,Response::Put(found) if found.block==b && found.last_transmission==AbsoluteTime::NEVER)
    );
    core.release(second.query)?;
    let final_part = core.admit(
        client,
        Search {
            seen: &final_seen,
            ..search(ka, BlockType::ANY, 0)
        },
    )?;
    assert!(final_part.merged && !final_part.assembling);
    assert_eq!(first.query, final_part.query);
    assert_eq!(core.seen(first.query)?.len(), 2);
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let prepared =
        reply(core.prepare_local(lookup, data(&ka, 1, 0, a), AbsoluteTime::UNIX_EPOCH)?)?;
    let _length = prepared.encode(a, &mut output)?;
    assert!(core.commit_reply(prepared)?);
    core.release(first.query)?;
    let third = core.admit(client, search(kb, BlockType::DBLOCK, 0))?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    core.disconnect(client)?;
    assert!(matches!(core.local_end(lookup), Err(Error::Stale)));
    assert!(matches!(core.descriptor(third.query), Err(Error::Stale)));
    let replacement = core.connect()?;
    assert_ne!(replacement, client);
    assert!(matches!(
        core.admit(client, search(ka, BlockType::DBLOCK, 0)),
        Err(Error::Stale)
    ));
    Ok(())
}

#[test]
fn disconnect_unlinks_ready_work_without_disturbing_another_clients_fragments() -> TestResult {
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 2];
    let mut buffers = [[[0_u8; 64]; 1]; 7];
    let mut slots = buffers.each_mut().map(|hashes| QuerySlot::new(hashes));
    let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
    let first = core.connect()?;
    let second = core.connect()?;
    let matching = search([1; 64], BlockType::UBLOCK, SEARCH_CONTINUED);
    let first_part = core.admit(first, matching)?;
    let second_part = core.admit(second, matching)?;
    let complete = |byte| search([byte; 64], BlockType::UBLOCK, 0);
    let first_ready = core.admit(first, complete(2))?.query;
    let other_part = core.admit(first, search([3; 64], BlockType::UBLOCK, SEARCH_CONTINUED))?;
    let active_route = core.admit(second, complete(4))?.query;
    let queued_route = core.admit(second, complete(5))?.query;
    let queued_local = core.admit(second, complete(6))?.query;

    let final_fragment = core.admit(first, complete(1))?;
    assert!(final_fragment.merged);
    assert_eq!(final_fragment.query, first_part.query);
    let final_fragment = core.admit(first, complete(3))?;
    assert!(final_fragment.merged);
    assert_eq!(final_fragment.query, other_part.query);
    assert!(core.next_local_if(|_| false)?.is_none());

    let local = core
        .next_local_if(|client| client == second)?
        .ok_or(Error::NotFound)?;
    assert_eq!(local.query_id(), active_route);
    core.local_end(local)?;
    let route = core.next_route()?.ok_or(Error::NotFound)?;
    assert_eq!(route.query_id(), active_route);
    let local = core
        .next_local_if(|client| client == second)?
        .ok_or(Error::NotFound)?;
    assert_eq!(local.query_id(), queued_route);
    core.local_end(local)?;
    let local = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(local.query_id(), first_ready);
    core.local_end(local)?;

    let mut retired = Vec::new();
    core.disconnect_with_routes(second, |route| retired.push(route))?;
    assert_eq!(retired, [route]);
    assert!(core.current_route(route.value()).is_none());
    for query in [second_part.query, queued_route, queued_local] {
        assert!(matches!(core.descriptor(query), Err(Error::Stale)));
    }
    let route = core.next_route()?.ok_or(Error::NotFound)?;
    assert_eq!(route.query_id(), first_ready);
    assert!(core.next_route()?.is_none());
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.query_id(), first_part.query);
    core.local_failed(lookup)?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.query_id(), other_part.query);

    let replacement = core.connect()?;
    assert_ne!(replacement, second);
    let new_query = core.admit(replacement, complete(1))?;
    assert!(!new_query.merged);
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.query_id(), first_part.query);
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.query_id(), new_query.query);
    assert_eq!(lookup.client(), replacement);
    Ok(())
}

#[test]
fn continued_seen_batches_preserve_exact_union_on_quota_refusal() -> TestResult {
    let digest = |suffix| {
        let mut digest = [3; 64];
        digest[63] = suffix;
        digest
    };
    let run = |slot: QuerySlot<'_>| -> TestResult {
        let mut instance = Instance::new();
        let mut clients = [ClientSlot::default()];
        let mut slots = [slot];
        let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
        let client = core.connect()?;
        let request = search([9; 64], BlockType::UBLOCK, SEARCH_CONTINUED);
        let initial = [5, 9, 1, 5].map(digest);
        let original = core.admit(
            client,
            Search {
                seen: initial.as_flattened(),
                ..request
            },
        )?;

        let ordered = [0, 1, 2, 5, 5, 6].map(digest);
        core.admit(
            client,
            Search {
                seen: ordered.as_flattened(),
                ..request
            },
        )?;
        let retained = [0, 1, 2, 5, 6, 9].map(digest);
        assert_eq!(core.seen(original.query)?, &retained);

        let final_request = Search {
            options: 0,
            ..request
        };
        let overflow = [8, 6, 4, 3, 3].map(digest);
        assert!(matches!(
            core.admit(
                client,
                Search {
                    seen: overflow.as_flattened(),
                    ..final_request
                }
            ),
            Err(Error::Capacity)
        ));
        assert_eq!(core.seen(original.query)?, &retained);
        assert!(core.next_local()?.is_none());

        let last = [8, 2, 3, 8, 9, 0, 5].map(digest);
        let full = core.admit(
            client,
            Search {
                seen: last.as_flattened(),
                ..request
            },
        )?;
        assert!(full.assembling && full.query == original.query);
        assert_eq!(
            core.seen(original.query)?,
            &[0, 1, 2, 3, 5, 6, 8, 9].map(digest)
        );
        let repeated = [9, 3, 8, 3].map(digest);
        let resumed = core.admit(
            client,
            Search {
                seen: repeated.as_flattened(),
                ..final_request
            },
        )?;
        assert_eq!(resumed.query, original.query);
        let lookup = core.next_local()?.ok_or(Error::NotFound)?;
        assert_eq!(lookup.query_id(), original.query);
        Ok(())
    };
    let mut storage = [[0; 64]; 8];
    run(QuerySlot::new(&mut storage))?;
    #[cfg(feature = "alloc")]
    run(QuerySlot::lazy(storage.len()))?;
    Ok(())
}

#[test]
fn ublock_authentication_precedes_seen_and_live_route_rescan_preserves_dedup() -> TestResult {
    let body = include_bytes!("ublock_vectors/c-keyword.bin");
    let key = hash512(&body[72..104]);
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 1];
    let mut hashes = [[0; 64]; 2];
    let mut slots = [QuerySlot::new(&mut hashes)];
    let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
    let client = core.connect()?;
    let admitted = core.admit(client, search(key, BlockType::UBLOCK, 0))?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let prepared = reply(core.prepare_local(
        lookup,
        data(&key, 9, 1, body),
        AbsoluteTime::from_micros(500),
    )?)?;
    assert!(core.seen(admitted.query)?.is_empty());
    assert!(!core.commit_reply(prepared)?);
    assert_eq!(core.seen(admitted.query)?, &[hash512(body)]);
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let advance = skip(core.prepare_local(
        lookup,
        data(&key, 9, 2, body),
        AbsoluteTime::from_micros(500),
    )?)?;
    assert_eq!(advance.reason(), SkipReason::Duplicate);
    core.skip(advance)?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.next_uid(), 3);
    core.local_end(lookup)?;
    let route = core.next_route()?.ok_or(Error::NotFound)?;
    assert_eq!(route.query_id(), admitted.query);
    assert_eq!(core.route_snapshot(route)?.0.query, key);
    let incoming = ClientPut {
        block_type: BlockType::UBLOCK,
        expiration: AbsoluteTime::UNIX_EPOCH,
        last_transmission: AbsoluteTime::NEVER,
        num_transmissions: 0,
        respect_offered: 0,
        block: body,
    };
    assert!(matches!(
        core.prepare_peer(route, incoming, AbsoluteTime::UNIX_EPOCH)?,
        PeerResult::Ignored(SkipReason::Duplicate)
    ));
    let mut tampered = body.to_vec();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(matches!(
        core.prepare_peer(
            route,
            ClientPut {
                block: &tampered,
                ..incoming
            },
            AbsoluteTime::UNIX_EPOCH
        )?,
        PeerResult::Ignored(SkipReason::Invalid(_))
    ));
    core.route_idle(route)?;
    assert!(core.next_route()?.is_none());
    core.retry_route(admitted.query)?;
    let replacement = core.next_route()?.ok_or(Error::NotFound)?;
    assert!(matches!(
        core.prepare_peer(route, incoming, AbsoluteTime::UNIX_EPOCH),
        Err(Error::Stale)
    ));
    core.rescan(admitted.query)?;
    assert_eq!(core.seen(admitted.query)?, &[hash512(body)]);
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.next_uid(), 0);
    core.local_end(lookup)?;
    assert!(core.next_route()?.is_none());
    core.disconnect(client)?;
    assert!(matches!(
        core.prepare_peer(replacement, incoming, AbsoluteTime::UNIX_EPOCH),
        Err(Error::Stale)
    ));
    Ok(())
}
#[test]
fn interrupted_keyword_sweep_accepts_new_low_uids_without_repeating_seen_results() -> TestResult {
    use gnunet_fs::{Content, ublock};

    let first = include_bytes!("ublock_vectors/c-keyword.bin");
    let publisher = ublock::Publisher::keyword(b"keyword", ublock::Limits::default())?;
    let key = *publisher.context().query();
    let mut wire = [0; 1024];
    let second = publisher.seal(
        b"",
        Content {
            key: [7; 64],
            query: [8; 64],
            size: 1,
        }
        .uri(),
        None,
        &mut wire,
    )?;
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 1];
    #[cfg(not(feature = "alloc"))]
    let mut hashes = [[0; 64]; 2];
    #[cfg(not(feature = "alloc"))]
    let mut slots = [QuerySlot::new(&mut hashes)];
    #[cfg(feature = "alloc")]
    let mut slots = [QuerySlot::lazy(2)];
    let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
    let client = core.connect()?;
    let query = core
        .admit(client, search(key, BlockType::UBLOCK, SEARCH_LOOPBACK_ONLY))?
        .query;
    let now = AbsoluteTime::UNIX_EPOCH;
    let mut output = [0; 2048];
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let first_reply = reply(core.prepare_local(lookup, data(&key, 9, 20, first), now)?)?;
    assert!(core.seen(query)?.is_empty());
    assert!(!core.commit_reply(first_reply)?);
    let lost = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lost.next_uid(), 21);
    core.local_interrupted(lost)?;
    assert!(!core.completed(query)?);
    assert!(core.next_local()?.is_none());
    assert!(core.next_route()?.is_none());
    assert!(matches!(core.local_end(lost), Err(Error::Stale)));

    core.rescan(query)?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    assert_eq!(lookup.next_uid(), 0);
    let duplicate = skip(core.prepare_local(lookup, data(&key, 9, 1, first), now)?)?;
    assert_eq!(duplicate.reason(), SkipReason::Duplicate);
    core.skip(duplicate)?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let second_reply = reply(core.prepare_local(lookup, data(&key, 9, 2, second.bytes()), now)?)?;
    let length = second_reply.encode(second.bytes(), &mut output)?;
    assert!(!core.commit_reply(second_reply)?);
    assert_eq!(core.seen(query)?.len(), 2);
    assert!(matches!(
        Response::decode(&output[..length])?,
        Response::Put(found) if found.block == second.bytes()
    ));
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    core.local_end(lookup)?;
    assert!(core.completed(query)?);
    core.release(query)?;
    Ok(())
}
#[test]
fn expiry_policy_ondemand_and_foreign_owner_do_not_fabricate_wire_completion() -> TestResult {
    let body = include_bytes!("ublock_vectors/c-keyword.bin");
    let key = hash512(&body[72..104]);
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 1];
    let mut hashes = [[0; 64]; 2];
    let mut slots = [QuerySlot::new(&mut hashes)];
    let mut core = Service::new(
        &mut instance,
        &mut clients,
        &mut slots,
        Limits {
            expire_ublocks: true,
            ..Limits::default()
        },
    )?;
    let client = core.connect()?;
    let admitted = core.admit(client, search(key, BlockType::UBLOCK, SEARCH_LOOPBACK_ONLY))?;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let advance =
        skip(core.prepare_local(lookup, data(&key, 9, 0, body), AbsoluteTime::UNIX_EPOCH)?)?;
    assert_eq!(advance.reason(), SkipReason::Expired);
    core.skip(advance)?;
    assert!(core.seen(admitted.query)?.is_empty());
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    core.local_end(lookup)?;
    assert!(core.completed(admitted.query)?);
    assert!(core.next_route()?.is_none());
    core.release(admitted.query)?;
    let cipher = b"encoded on-demand bytes";
    let key = hash512(cipher);
    let query = core.admit(client, search(key, BlockType::DBLOCK, 0))?.query;
    let lookup = core.next_local()?.ok_or(Error::NotFound)?;
    let mut descriptor = [0; 72];
    descriptor[..64].fill(5);
    descriptor[64..].copy_from_slice(&99_u64.to_be_bytes());
    assert!(
        matches!(core.prepare_local(lookup,data(&key,6,u64::MAX,&descriptor),AbsoluteTime::UNIX_EPOCH)?,LocalResult::OnDemand(value) if value.file_id==[5;64] && value.offset==99)
    );
    let mut other_instance = Instance::new();
    let mut other_clients = [ClientSlot::default(); 1];
    let mut other_hashes = [];
    let mut other_slots = [QuerySlot::new(&mut other_hashes)];
    let mut other = Service::new(
        &mut other_instance,
        &mut other_clients,
        &mut other_slots,
        Limits::default(),
    )?;
    let foreign = other.connect()?;
    assert!(matches!(other.local_end(lookup), Err(Error::Stale)));
    assert!(matches!(core.disconnect(foreign), Err(Error::Stale)));
    let advance = core.skip_local(lookup, u64::MAX, SkipReason::Invalid(Error::Io))?;
    core.skip(advance)?;
    assert!(!core.completed(query)?);
    assert!(core.next_local()?.is_none());
    assert!(core.next_route()?.is_some());
    Ok(())
}

#[test]
fn current_route_snapshot_borrows_committed_seen_and_rejects_old_authority() -> TestResult {
    let body = include_bytes!("ublock_vectors/c-keyword.bin");
    let key = hash512(&body[72..104]);
    let mut instance = Instance::new();
    let mut clients = [ClientSlot::default(); 1];
    let mut hashes = [[0; 64]; 2];
    let mut slots = [QuerySlot::new(&mut hashes)];
    let mut core = Service::new(&mut instance, &mut clients, &mut slots, Limits::default())?;
    let client = core.connect()?;
    let original = core.admit(client, search(key, BlockType::UBLOCK, 0))?;
    let local = core.next_local()?.ok_or(Error::NotFound)?;
    core.local_end(local)?;
    let route = core.next_route()?.ok_or(Error::NotFound)?;
    assert_eq!(core.owned_routes(), 1);
    assert_eq!(core.current_route(route.value()), Some(route));
    assert!(core.route_snapshot(route)?.1.is_empty());
    let incoming = ClientPut {
        block_type: BlockType::UBLOCK,
        expiration: AbsoluteTime::NEVER,
        last_transmission: AbsoluteTime::NEVER,
        num_transmissions: 0,
        respect_offered: 0,
        block: body,
    };
    let PeerResult::Reply(reply) = core.prepare_peer(route, incoming, AbsoluteTime::UNIX_EPOCH)?
    else {
        return Err(Error::InvalidInput.into());
    };
    assert!(core.route_snapshot(route)?.1.is_empty());
    assert!(!core.commit_reply(reply)?);
    let (actual, seen) = core.route_snapshot(route)?;
    assert_eq!(actual.query, key);
    assert_eq!(actual.block_type, BlockType::UBLOCK);
    assert_eq!(seen, &[hash512(body)]);
    assert!(matches!(
        core.retry_route(original.query),
        Err(Error::WouldBlock)
    ));
    core.rescan_queries();
    assert_eq!(core.current_route(route.value()), Some(route));
    assert!(core.next_route()?.is_none());
    core.route_idle(route)?;
    assert_eq!(core.owned_routes(), 0);
    assert!(core.current_route(route.value()).is_none());
    assert!(matches!(core.route_snapshot(route), Err(Error::Stale)));
    core.rescan_queries();
    let current = core.next_route()?.ok_or(Error::NotFound)?;
    assert!(matches!(core.route_snapshot(route), Err(Error::Stale)));
    assert!(core.current_route(route.value()).is_none());
    assert_eq!(core.route_snapshot(current)?.1, &[hash512(body)]);
    let mut retired = None;
    core.disconnect_with_routes(client, |route| retired = Some(route))?;
    assert_eq!(retired, Some(current));
    assert_eq!(core.owned_routes(), 0);
    assert!(matches!(core.route_snapshot(current), Err(Error::Stale)));
    let replacement = core.connect()?;
    let query = core
        .admit(replacement, search(key, BlockType::UBLOCK, 0))?
        .query;
    let local = core.next_local()?.ok_or(Error::NotFound)?;
    core.local_end(local)?;
    let latest = core.next_route()?.ok_or(Error::NotFound)?;
    assert_eq!(latest.query_id(), query);
    assert_eq!(latest.client(), replacement);
    assert!(latest.value() > current.value());
    assert!(core.current_route(current.value()).is_none());
    assert_eq!(core.current_route(latest.value()), Some(latest));
    Ok(())
}

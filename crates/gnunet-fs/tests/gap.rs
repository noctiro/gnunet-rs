//! Deterministic codec/ownership models; no CORE/socket/native service.
use gnunet_fs::{
    content::encode_data,
    gap::{
        self, Entropy, NeighborSlot, PathSlot, ResultState, RouteSlot, Router, Selection, privacy,
    },
};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    fs::BlockType,
    fs_gap::{GET_PREFIX, Get, MigrationStop, Put, RETURN_TO, TRANSMIT_TO},
};
struct Zero;
impl Entropy for Zero {
    fn uniform(&mut self, upper: u32) -> Result<u32, Error> {
        if upper == 0 {
            Err(Error::InvalidInput)
        } else {
            Ok(0)
        }
    }
}

#[test]
fn complete_query_write_retries_on_the_original_neighbor_within_distinct_fanout()
-> Result<(), Error> {
    let mut instance = gap::Instance::new();
    let mut neighbors = [NeighborSlot::default(); 2];
    let mut bytes = [0; 512];
    let mut routes = [RouteSlot::new(&mut bytes)];
    let mut paths = [PathSlot::default(); 2];
    let mut output = [0; 512];
    let mut router = Router::new(
        &mut instance,
        &mut neighbors,
        &mut routes,
        &mut paths,
        &mut output,
        gap::Limits {
            fanout: 2,
            ..gap::Limits::default()
        },
    )?;
    let peer = router.attach([1; 32])?;
    let other = router.attach([2; 32])?;
    let selection = Selection::new(BlockType::DBLOCK, [3; 64])?;
    let admitted = router.start(
        gap::LocalQuery {
            selection: &selection,
            tag: 1,
            anonymity: 1,
            priority: 0,
            ttl_seconds: 30,
        },
        0,
    )?;
    let job = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(
        router.source_finished(job.route, None)?,
        ResultState::NoBlock
    );
    let fresh = router.query_requirement(admitted.route, peer)?;
    let first = router.prepare_query(admitted.route, peer, 0, &mut Zero)?;
    router.admitted(first)?;
    assert!(matches!(
        router.written_for_forwarding(first),
        Err(Error::NotReady)
    ));
    let write_time = AbsoluteTime::from_micros(17);
    assert_eq!(
        router.observe_full_write(first, write_time),
        Err(Error::NotReady)
    );
    assert_eq!(
        router
            .query_transmissions(admitted.route)?
            .num_transmissions,
        0
    );
    router.exposed(first)?;
    router.observe_full_write(first, write_time)?;
    router.observe_full_write(first, AbsoluteTime::from_micros(18))?;
    let observed = router.query_transmissions(admitted.route)?;
    assert_eq!(observed.last_transmission, write_time);
    assert_eq!(observed.num_transmissions, 1);
    let (fact, seed) = router.written_for_forwarding(first)?;
    assert!(fact.written);
    assert!(!router.requirement_current(fresh));
    let retry = router
        .schedule_retry(seed.ok_or(Error::NotFound)?, 1_000_000, &mut Zero)?
        .ok_or(Error::NotReady)?;
    let ready_at = retry.ready_at();
    assert_eq!(ready_at, 6_000_000);
    assert_eq!(retry.neighbor(), peer);
    assert_eq!(retry.route(), admitted.route);
    let requirement = router.retry_requirement(&retry)?;
    assert_ne!(requirement, fresh);
    assert!(router.requirement_current(requirement));

    let mut privacy_instance = privacy::Instance::new();
    let mut credits = [privacy::CreditSlot::new()];
    let mut intents = [privacy::IntentSlot::new(); 2];
    let mut privacy = privacy::Policy::new(
        &mut privacy_instance,
        &mut credits,
        &mut intents,
        privacy::Limits::default(),
    )?;
    let privacy::Admission::Ready(permit) = privacy.admit(requirement, ready_at, &mut Zero)? else {
        return Err(Error::NotReady);
    };
    let tx = router.prepare_retry_with_permit(retry, ready_at, &mut Zero, permit)?;
    let (target, wire) = router.send_bytes(tx)?;
    assert_eq!(target, peer);
    assert_eq!(Get::decode(wire)?.ttl_seconds, 24);
    privacy.bind(permit, tx)?;
    router.admitted(tx)?;
    router.exposed(tx)?;
    privacy.exposed(permit)?;
    let (fact, seed) = router.written_for_forwarding(tx)?;
    privacy.settle(permit, fact, ready_at, true, true)?;
    let second = router
        .schedule_retry(seed.ok_or(Error::NotFound)?, ready_at, &mut Zero)?
        .ok_or(Error::NotReady)?;

    let other_tx = router.prepare_query(admitted.route, other, ready_at, &mut Zero)?;
    assert!(!router.send_failed(other_tx)?.written);
    assert!(matches!(
        router.written_for_forwarding(other_tx),
        Err(Error::StaleGeneration)
    ));
    assert!(router.forwarding().next().is_none());
    let next_requirement = router.retry_requirement(&second)?;
    assert_ne!(next_requirement, requirement);
    assert!(router.retry_current(&second, ready_at));

    let _original_loss = router.disconnect(peer)?;
    let replacement = router.attach([1; 32])?;
    assert_ne!(replacement, peer);
    assert!(!router.retry_current(&second, ready_at));
    assert_eq!(
        router.retry_requirement(&second),
        Err(Error::StaleGeneration)
    );
    assert!(!router.requirement_current(next_requirement));
    Ok(())
}

#[test]
fn official_get_identity_order_signed_seconds_and_put_have_no_private_fields() -> Result<(), Error>
{
    let key = [0x11; 64];
    let mut identities = [0; 96];
    identities[..32].fill(1);
    identities[32..64].fill(2);
    identities[64..].fill(3);
    let bloom = [0x55; 12];
    let mut bytes = [0xa5; 256];
    let get = Get {
        block_type: BlockType::DBLOCK,
        priority: 42,
        ttl_seconds: -12345,
        reserved: 0,
        bitmap: 7,
        query: &key,
        identities: &identities,
        bloom: &bloom,
    };
    let length = get.encode(&mut bytes)?;
    assert_eq!(length, GET_PREFIX + 96 + 12);
    assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 137);
    assert_eq!(&bytes[12..16], &(-12345_i32).to_be_bytes());
    assert_eq!(&bytes[24..88], &key);
    let decoded = Get::decode(&bytes[..length])?;
    assert_eq!(decoded, get);
    assert_eq!(decoded.identity(RETURN_TO)?, Some(&[1; 32]));
    assert_eq!(decoded.identity(TRANSMIT_TO)?, Some(&[3; 32]));
    let mut unchanged = [0xa5; 256];
    assert_eq!(
        Get {
            bloom: &[1, 2, 3],
            ..get
        }
        .encode(&mut unchanged),
        Err(Error::Malformed)
    );
    assert_eq!(unchanged, [0xa5; 256]);
    let put = Put {
        block_type: BlockType::IBLOCK,
        expiration: AbsoluteTime::from_micros(777),
        block: b"original encrypted bytes",
    };
    let length = put.encode(&mut bytes)?;
    assert_eq!(length, 16 + put.block.len());
    assert_eq!(u16::from_be_bytes([bytes[2], bytes[3]]), 138);
    assert_eq!(Put::decode(&bytes[..length])?, put);
    assert_eq!(
        Put {
            block_type: BlockType::new(6),
            ..put
        }
        .encode(&mut unchanged),
        Err(Error::Unsupported)
    );
    assert_eq!(unchanged, [0xa5; 256]);
    let stop = MigrationStop {
        reserved: 0,
        duration: gnunet_wire::official::RelativeTime::from_micros(0x0102_0304_0506_0708),
    };
    let length = stop.encode(&mut bytes)?;
    assert_eq!(length, 16);
    assert_eq!(
        &bytes[..16],
        &[0, 16, 0, 139, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(MigrationStop::decode(&bytes[..length])?, stop);
    assert_eq!(MigrationStop::decode(&bytes[..8]), Err(Error::Truncated));
    assert_eq!(
        MigrationStop::decode(&[0, 8, 0, 139, 0, 0, 0, 0]),
        Err(Error::Malformed)
    );
    let forever = MigrationStop {
        duration: gnunet_wire::official::RelativeTime::FOREVER,
        ..stop
    };
    forever.encode(&mut bytes)?;
    assert_eq!(MigrationStop::decode(&bytes[..16])?, forever);
    let mut too_short = [0xa5; 15];
    assert_eq!(forever.encode(&mut too_short), Err(Error::Capacity));
    assert_eq!(too_short, [0xa5; 15]);
    Ok(())
}

#[test]
fn routed_content_return_path_elapsed_ttl_and_original_loss_are_bounded() -> Result<(), Error> {
    let mut instance = gap::Instance::new();
    let mut neighbors = [NeighborSlot::default(); 4];
    let mut data = [[0; 2048]; 4];
    let mut routes = data.each_mut().map(|bytes| RouteSlot::new(bytes));
    let mut paths = [PathSlot::default(); 8];
    let mut output = [0; 2048];
    let mut router = Router::new(
        &mut instance,
        &mut neighbors,
        &mut routes,
        &mut paths,
        &mut output,
        gap::Limits::default(),
    )?;
    let ingress = router.attach([1; 32])?;
    let reverse = router.attach([2; 32])?;
    let onward = router.attach([3; 32])?;
    let mut ciphertext = [0; 128];
    let encoded = encode_data(b"real encrypted GAP block", &mut ciphertext)?;
    let selection = Selection::new(BlockType::DBLOCK, encoded.key().query)?;
    let mut ids = [0; 64];
    ids[..32].fill(2);
    ids[32..].fill(3);
    let get = Get {
        block_type: selection.kind(),
        priority: 15000,
        ttl_seconds: 60000,
        reserved: 0,
        bitmap: RETURN_TO | TRANSMIT_TO,
        query: &selection.query,
        identities: &ids,
        bloom: &[],
    };
    let mut query_wire = [0; 256];
    let qsize = get.encode(&mut query_wire)?;
    let original = router.receive_get(ingress, &query_wire[..qsize], 0, &mut Zero)?;
    let duplicate = router.receive_get(ingress, &query_wire[..qsize], 0, &mut Zero)?;
    assert_eq!(router.next_deadline(0), Some(60_000_000));
    assert_eq!(duplicate.route, original.route);
    assert_eq!(duplicate.path, original.path);
    assert!(duplicate.joined);
    let source = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(source.selection, selection);
    assert!(router.next_lookup().is_none());
    assert_eq!(
        router.prepare_query(original.route, onward, 0, &mut Zero),
        Err(Error::NotReady)
    );
    assert_eq!(
        router.source_finished(source.route, None)?,
        ResultState::NoBlock
    );
    assert_eq!(
        router.prepare_query(original.route, ingress, 0, &mut Zero),
        Err(Error::PermissionDenied)
    );
    let tx = router.prepare_query(original.route, onward, 2_500_000, &mut Zero)?;
    let (target, wire) = router.send_bytes(tx)?;
    assert_eq!(target, onward);
    let forwarded = Get::decode(wire)?;
    assert_eq!(forwarded.ttl_seconds, 49997); // 60000 - C10000 decrement - actual elapsed2.5s, truncation.
    assert_eq!(forwarded.query, &selection.query);
    assert_eq!(forwarded.bitmap, TRANSMIT_TO);
    assert_eq!(forwarded.identity(TRANSMIT_TO)?, Some(&[3; 32]));
    assert_eq!(router.written(tx), Err(Error::NotReady));
    router.admitted(tx)?;
    router.exposed(tx)?;
    let written = router.written(tx)?;
    assert!(written.written);
    assert_eq!(
        router.prepare_query(original.route, onward, 2_500_000, &mut Zero),
        Err(Error::PermissionDenied)
    );
    // A real source-clock rollback keeps the same absolute wire target; it is
    // neither clamped nor replaced by a hidden monotonic clock.
    let extra = router.attach([8; 32])?;
    let rolled = router.prepare_query(original.route, extra, 1_500_000, &mut Zero)?;
    assert_eq!(
        Get::decode(router.send_bytes(rolled)?.1)?.ttl_seconds,
        49998
    );
    let stopped = router.send_failed(rolled)?;
    assert!(!stopped.admitted && !stopped.exposed && !stopped.written);
    let put = Put {
        block_type: selection.kind(),
        expiration: AbsoluteTime::from_micros(987654321),
        block: encoded.bytes(),
    };
    let mut reply = [0; 256];
    let size = put.encode(&mut reply)?;
    assert_eq!(
        router.receive_put(onward, &reply[..size])?,
        ResultState::Retained
    );
    assert_eq!(
        router.receive_put(onward, &reply[..size])?,
        ResultState::Duplicate
    );
    // Actual positive ownership survives an elapsed local residence while a
    // consumer is blocked; expiry must not erase observed real result bytes.
    assert!(router.expire(61_000_000)?.is_none());
    assert_eq!(router.next_deadline(61_000_000), None);
    let back = router.prepare_reply(original.path)?;
    let (target, wire) = router.send_bytes(back)?;
    assert_eq!(target, reverse);
    assert_eq!(wire, &reply[..size]);
    router.admitted(back)?;
    router.exposed(back)?;
    router.retire_neighbor_paths(reverse)?;
    assert_eq!(router.collect_ready(61_000_000)?, 0);
    assert_eq!(router.pending_send(), Some(back));
    assert_eq!(router.send_bytes(back)?.1, &reply[..size]);
    let loss = router.disconnect(reverse)?;
    let pending = loss.pending.ok_or(Error::NotFound)?;
    assert_eq!(pending.transmit, back);
    assert!(pending.admitted && pending.exposed && !pending.written);
    let replacement = router.attach([4; 32])?;
    assert_ne!(replacement, reverse);
    assert_eq!(router.peer(reverse), Err(Error::StaleGeneration));
    assert_eq!(router.prepare_reply(original.path), Err(Error::Closed));
    assert_eq!(router.send_bytes(back), Err(Error::StaleGeneration));

    // Negative signed TTL is still forwardable. A real source failure is
    // explicitly distinct from an original no-transferable-block terminal.
    let negative = router.start(
        gap::LocalQuery {
            selection: &Selection::new(BlockType::DBLOCK, [9; 64])?,
            tag: 90,
            anonymity: 1,
            priority: 1,
            ttl_seconds: -1,
        },
        3_000_000,
    )?;
    let failed_source = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(failed_source.route, negative.route);
    assert_eq!(
        router.source_failed(failed_source.route)?,
        ResultState::SourceFailed
    );
    let unsent = router.prepare_query(negative.route, onward, 5_000_000, &mut Zero)?;
    assert_eq!(Get::decode(router.send_bytes(unsent)?.1)?.ttl_seconds, -3);
    let refused = router.send_failed(unsent)?;
    assert!(!refused.admitted && !refused.exposed && !refused.written);
    router.cancel(negative.path)?;
    assert_eq!(router.collect_ready(5_000_000)?, 0);

    let local = router.start(
        gap::LocalQuery {
            selection: &Selection::new(BlockType::IBLOCK, selection.query)?,
            tag: 77,
            anonymity: 1,
            priority: 1,
            ttl_seconds: -1,
        },
        5_000_000,
    )?;
    let source = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(source.route, local.route);
    router.cancel(local.path)?;
    assert_eq!(
        router.collect(local.route, 65_000_001),
        Err(Error::WouldBlock)
    );
    assert_eq!(router.collect_ready(65_000_001)?, 2);
    assert!(router.routes().eq([local.route]));
    let size = Put {
        block_type: BlockType::IBLOCK,
        ..put
    }
    .encode(&mut reply)?;
    assert_eq!(
        router.source_finished(source.route, Some(&reply[..size]))?,
        ResultState::Retired
    );
    assert_eq!(router.collect_ready(65_000_001)?, 1);
    assert_eq!(
        router.source_finished(source.route, None),
        Err(Error::StaleGeneration)
    );
    assert!(matches!(
        router.start(
            gap::LocalQuery {
                selection: &selection,
                tag: 88,
                anonymity: 2,
                priority: 1,
                ttl_seconds: 0,
            },
            65_000_001,
        ),
        Err(Error::Unsupported)
    ));
    router.request_shutdown();
    assert!(router.quiesced());
    assert_eq!(router.collect_ready(65_000_001)?, 0);
    Ok(())
}

#[test]
fn rotation_slot_boundaries_survive_cancellation_until_collection() -> Result<(), Error> {
    let mut instance = gap::Instance::new();
    let mut neighbors = [NeighborSlot::default(); 1];
    let mut data = [[0; 512]; 2];
    let mut routes = data.each_mut().map(|bytes| RouteSlot::new(bytes));
    let mut paths = [PathSlot::default(); 4];
    let mut output = [0; 512];
    let mut router = Router::new(
        &mut instance,
        &mut neighbors,
        &mut routes,
        &mut paths,
        &mut output,
        gap::Limits::default(),
    )?;
    let mut ciphertext = [0; 128];
    let encoded = encode_data(b"shared ready return", &mut ciphertext)?;
    let selection = Selection::new(BlockType::DBLOCK, encoded.key().query)?;
    let pending = Selection::new(BlockType::DBLOCK, [7; 64])?;
    let query = gap::LocalQuery {
        selection: &selection,
        tag: 1,
        anonymity: 1,
        priority: 1,
        ttl_seconds: 0,
    };
    let first = router.start(query, 0)?;
    let middle = router.start(
        gap::LocalQuery {
            selection: &pending,
            tag: 2,
            ..query
        },
        0,
    )?;
    let last = router.start(gap::LocalQuery { tag: 3, ..query }, 0)?;
    assert_eq!(first.route, last.route);
    assert_eq!(router.previous_ready_return(None)?, None);

    let mut reply = [0; 256];
    let size = Put {
        block_type: selection.kind(),
        expiration: AbsoluteTime::NEVER,
        block: encoded.bytes(),
    }
    .encode(&mut reply)?;
    let source = router.next_lookup().ok_or(Error::NotReady)?;
    assert_eq!(source.route, first.route);
    assert_eq!(
        router.source_finished(source.route, Some(&reply[..size]))?,
        ResultState::Retained
    );
    assert_eq!(router.next_forwarding_route(first.route)?, None);
    let source = router.next_lookup().ok_or(Error::NotReady)?;
    assert_eq!(source.route, middle.route);
    assert_eq!(
        router.source_finished(source.route, None)?,
        ResultState::NoBlock
    );
    assert_eq!(
        router.next_forwarding_route(first.route)?,
        Some(middle.route)
    );
    assert_eq!(router.next_ready_return(first.path)?, Some(last.path));
    assert_eq!(router.previous_ready_return(None)?, Some(last.path));
    router.cancel(last.path)?;
    assert_eq!(router.next_ready_return(first.path)?, None);
    assert_eq!(
        router.previous_ready_return(Some(last.path))?,
        Some(first.path)
    );
    assert_eq!(router.local_result(first.path)?, Some((1, &reply[..size])));
    router.cancel(first.path)?;
    assert_eq!(router.previous_ready_return(Some(first.path))?, None);
    assert!(router.retiring(first.route)?);
    assert!(router.ready_returns().next().is_none());
    router.collect(first.route, router.residence_deadline(first.route)?)?;
    assert_eq!(
        router.previous_ready_return(Some(first.path)),
        Err(Error::StaleGeneration)
    );
    assert_eq!(
        router.next_ready_return(first.path),
        Err(Error::StaleGeneration)
    );
    assert_eq!(
        router.next_forwarding_route(first.route),
        Err(Error::StaleGeneration)
    );
    Ok(())
}

#[test]
fn repeated_content_get_uses_a_fresh_local_owner_before_old_residence_ends() -> Result<(), Error> {
    let mut instance = gap::Instance::new();
    let mut neighbors = [NeighborSlot::default(); 2];
    #[cfg(not(feature = "alloc"))]
    let mut data = [[0; 512]; 4];
    #[cfg(not(feature = "alloc"))]
    let mut routes = data.each_mut().map(|bytes| RouteSlot::new(bytes));
    #[cfg(feature = "alloc")]
    let mut routes: [RouteSlot<'_>; 4] = std::array::from_fn(|_| RouteSlot::with_result_limit(512));
    let mut paths = [PathSlot::default(); 8];
    let mut output = [0; 512];
    let mut router = Router::new(
        &mut instance,
        &mut neighbors,
        &mut routes,
        &mut paths,
        &mut output,
        gap::Limits::default(),
    )?;
    let peer = router.attach([1; 32])?;
    let mut ciphertext = [0; 128];
    let encoded = encode_data(b"the same file block at two positions", &mut ciphertext)?;
    let selection = Selection::new(BlockType::DBLOCK, encoded.key().query)?;
    let query = gap::LocalQuery {
        selection: &selection,
        tag: 1,
        anonymity: 0,
        priority: 1,
        ttl_seconds: 0,
    };
    let first = router.start_with_seen(query, 0, &[], &mut Zero)?;
    let source = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(source.route, first.route);
    assert_eq!(
        router.source_finished(source.route, None)?,
        ResultState::NoBlock
    );
    let old_send = router.prepare_query(first.route, peer, 0, &mut Zero)?;
    assert_eq!(
        Get::decode(router.send_bytes(old_send)?.1)?.query,
        &selection.query
    );
    router.admitted(old_send)?;
    router.exposed(old_send)?;
    let mut reply = [0; 256];
    let size = Put {
        block_type: selection.kind(),
        expiration: AbsoluteTime::from_micros(987654321),
        block: encoded.bytes(),
    }
    .encode(&mut reply)?;
    assert_eq!(
        router.receive_put(peer, &reply[..size])?,
        ResultState::Retained
    );
    assert_eq!(router.local_result(first.path)?, Some((1, &reply[..size])));
    router.commit_local(first.path)?;
    assert!(router.retiring(first.route)?);
    assert!(router.local_result(first.path)?.is_none());
    assert_eq!(router.pending_send(), Some(old_send));
    // Reusing the old identity or receiving a neighbor replay still cannot
    // revive its terminal path, even though a new local identity may proceed.
    assert!(matches!(
        router.start_with_seen(query, 0, &[], &mut Zero),
        Err(Error::Closed)
    ));
    let mut request = [0; 128];
    let qsize = Get {
        block_type: selection.kind(),
        priority: 1,
        ttl_seconds: 0,
        reserved: 0,
        bitmap: 0,
        query: &selection.query,
        identities: &[],
        bloom: &[],
    }
    .encode(&mut request)?;
    assert!(matches!(
        router.receive_get(peer, &request[..qsize], 0, &mut Zero),
        Err(Error::Closed)
    ));
    let second = router.start_with_seen(gap::LocalQuery { tag: 2, ..query }, 0, &[], &mut Zero)?;
    assert!(!second.joined);
    assert_ne!(second.route, first.route);
    assert_eq!(router.pending_send(), Some(old_send));
    let concurrent =
        router.start_with_seen(gap::LocalQuery { tag: 3, ..query }, 0, &[], &mut Zero)?;
    assert!(concurrent.joined);
    assert_eq!(concurrent.route, second.route);
    let source = router.next_lookup().ok_or(Error::NotFound)?;
    assert_eq!(source.route, second.route);
    assert_eq!(
        router.source_finished(source.route, None)?,
        ResultState::NoBlock
    );
    // Only the real old completion releases its original native send slot.
    assert!(router.written(old_send)?.written);
    let new_send = router.prepare_query(second.route, peer, 0, &mut Zero)?;
    assert_eq!(
        Get::decode(router.send_bytes(new_send)?.1)?.query,
        &selection.query
    );
    router.admitted(new_send)?;
    router.exposed(new_send)?;
    assert!(router.written(new_send)?.written);
    assert_eq!(
        router.receive_put(peer, &reply[..size])?,
        ResultState::Retained
    );
    assert!(router.local_result(first.path)?.is_none());
    assert_eq!(router.local_result(second.path)?, Some((2, &reply[..size])));
    assert_eq!(
        router.local_result(concurrent.path)?,
        Some((3, &reply[..size]))
    );
    router.commit_local(second.path)?;
    assert!(router.local_result(second.path)?.is_none());
    assert!(router.positive_pending(second.route)?);
    assert_eq!(
        router.local_result(concurrent.path)?,
        Some((3, &reply[..size]))
    );
    router.commit_local(concurrent.path)?;
    assert!(router.retiring(second.route)?);
    assert!(!router.positive_pending(second.route)?);
    assert!(router.local_result(concurrent.path)?.is_none());
    assert!(router.retiring(first.route)?);
    Ok(())
}

#[cfg(feature = "alloc")]
#[test]
fn local_delivery_moves_only_the_last_consumer_with_owned_storage() -> Result<(), Error> {
    use gnunet_wire::official::{
        MAX_MESSAGE_SIZE,
        fs::{CLIENT_PUT_PREFIX, ClientPut, Response},
        fs_gap::PUT_PREFIX,
    };

    let put = Put {
        block_type: BlockType::DBLOCK,
        expiration: AbsoluteTime::from_micros(1234),
        block: b"one block for multiple local return paths",
    };
    let selection = Selection::new(put.block_type, gap::validate_put(put)?)?;
    let mut wire = [0; 128];
    let len = put.encode(&mut wire)?;
    let wire = &wire[..len];
    let with_headroom = len + CLIENT_PUT_PREFIX - PUT_PREFIX;
    let mut fixed = [0; 128];
    for (route, transfers, preserves_payload) in [
        (RouteSlot::with_result_limit(with_headroom), true, true),
        (RouteSlot::with_result_limit(len), true, false),
        (RouteSlot::new(&mut fixed[..len]), false, false),
    ] {
        let mut instance = gap::Instance::new();
        let mut neighbors = [NeighborSlot::default()];
        let mut routes = [route];
        let mut paths = [PathSlot::default(); 2];
        let mut out = [0; 128];
        let mut router = Router::new(
            &mut instance,
            &mut neighbors,
            &mut routes,
            &mut paths,
            &mut out,
            gap::Limits::default(),
        )?;
        let peer = router.attach([1; 32])?;
        let query = gap::LocalQuery {
            selection: &selection,
            tag: 1,
            anonymity: 1,
            priority: 0,
            ttl_seconds: 30,
        };
        let first = router.start(query, 0)?;
        let last = router.start(gap::LocalQuery { tag: 2, ..query }, 0)?;
        assert_eq!(first.route, last.route);
        assert_eq!(router.receive_put(peer, wire)?, ResultState::Retained);
        let (_, original) = router.local_result(first.path)?.ok_or(Error::NotReady)?;
        let payload = Put::decode(original)?.block.as_ptr();

        let copied = router.take_local_result(first.path)?;
        assert_eq!(copied.bytes(), wire);
        assert_ne!(Put::decode(copied.bytes())?.block.as_ptr(), payload);
        assert!(router.local_result(first.path)?.is_none());
        let (tag, held) = router.local_result(last.path)?.ok_or(Error::NotReady)?;
        assert_eq!(tag, 2);
        assert_eq!(Put::decode(held)?.block.as_ptr(), payload);

        let mut moved = router.take_local_result(last.path)?;
        assert_eq!(moved.bytes(), wire);
        assert_eq!(
            Put::decode(moved.bytes())?.block.as_ptr() == payload,
            transfers
        );
        if transfers {
            let limit = if preserves_payload {
                with_headroom
            } else {
                len
            };
            assert!(moved.retained_bytes() <= limit);
        }
        assert!(!router.positive_pending(last.route)?);
        assert!(router.retiring(last.route)?);

        let local_put = ClientPut {
            block_type: put.block_type,
            expiration: put.expiration,
            last_transmission: AbsoluteTime::from_micros(4321),
            num_transmissions: 3,
            respect_offered: 4,
            block: put.block,
        };
        let mut prefix = [0; CLIENT_PUT_PREFIX];
        local_put.encode_prefix(&mut prefix)?;
        moved.replace_prefix(PUT_PREFIX, &prefix, MAX_MESSAGE_SIZE)?;
        assert_eq!(Response::decode(moved.bytes())?, Response::Put(local_put));
        assert_eq!(
            moved.bytes()[CLIENT_PUT_PREFIX..].as_ptr() == payload,
            preserves_payload
        );
    }
    Ok(())
}

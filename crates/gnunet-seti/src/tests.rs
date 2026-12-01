#![expect(
    clippy::panic_in_result_fn,
    reason = "Focused reconciliation and lifecycle models assert original provenance and results"
)]
use super::*;
use gnunet_crypto::Entropy;
use gnunet_wire::official::seti as wire;

struct Random(u32);
impl Entropy for Random {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 17;
            self.0 ^= self.0 << 5;
            *byte = self.0 as u8;
        }
        Ok(())
    }
}
const ELEMENT_SLOTS: usize = 80;

#[cfg(not(feature = "alloc"))]
struct Backing {
    membership: [u8; OperationSlot::membership_bytes(ELEMENT_SLOTS)],
    bloom: [u8; 512],
    context: [u8; 32],
}
fn with_service(
    run: impl FnOnce(&mut Service<'_, '_, '_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut domain = Instance::new();
    let mut clients = [ClientSlot::new(); 3];
    let mut sets = [SetSlot::new(); 2];
    let mut listeners = [ListenerSlot::new(); 1];
    #[cfg(not(feature = "alloc"))]
    let mut bodies = [[0; 16]; ELEMENT_SLOTS];
    #[cfg(not(feature = "alloc"))]
    let mut elements = bodies.each_mut().map(|b| ElementSlot::new(b));
    #[cfg(feature = "alloc")]
    let mut elements: [_; ELEMENT_SLOTS] = core::array::from_fn(|_| ElementSlot::with_limit(16));
    #[cfg(not(feature = "alloc"))]
    let mut backing = core::array::from_fn::<_, 3, _>(|_| Backing {
        membership: [0; OperationSlot::membership_bytes(ELEMENT_SLOTS)],
        bloom: [0; 512],
        context: [0; 32],
    });
    #[cfg(not(feature = "alloc"))]
    let mut operations = backing
        .each_mut()
        .map(|b| OperationSlot::new(&mut b.membership, &mut b.bloom, &mut b.context));
    #[cfg(feature = "alloc")]
    let mut operations = core::array::from_fn::<_, 3, _>(|_| OperationSlot::with_limits(512, 32));
    let mut service = Service::new(
        &mut domain,
        &mut clients,
        &mut sets,
        &mut listeners,
        &mut elements,
        &mut operations,
        Limits {
            bloom_bytes: 512,
            element_bytes: 16,
            ..Limits::default()
        },
    )?;
    run(&mut service)
}
fn settle<'id>(service: &mut Service<'id, '_, '_>, effect: Effect<'id>) -> Result<(), Error> {
    service.queued(effect)?;
    service.exposed(effect)?;
    service.written(effect)
}

#[test]
fn undersized_output_leaves_the_original_frame_ready() -> Result<(), Error> {
    with_service(|service| {
        let client = service.attach()?;
        let set = service.create(client)?;
        let operation = service.evaluate(
            set,
            1,
            Evaluation {
                peer: [2; 32],
                app_id: [9; 64],
                mode: ResultMode::Removed,
                context: None,
                deadline: 1000,
            },
        )?;
        service.bind_peer(operation, [2; 32])?;
        let mut bytes = [0xa5; 128];
        let len = service
            .next_peer_output_len(operation)?
            .ok_or(Error::NotReady)?;
        let serial = service.domain.next.get();
        assert!(matches!(
            service.prepare_peer(operation, &mut bytes[..len - 1]),
            Err(Error::Capacity)
        ));
        assert_eq!(bytes[..len], [0xa5; 128][..len]);
        assert_eq!(service.domain.next.get(), serial);
        assert_eq!(service.next_peer_output_len(operation)?, Some(len));
        let ready = service
            .prepare_peer(operation, &mut bytes[..len])?
            .ok_or(Error::NotReady)?;
        assert_eq!(ready.bytes.len(), len);
        assert!(matches!(
            PeerMessage::decode(ready.bytes)?,
            PeerMessage::OperationRequest { .. }
        ));
        settle(service, ready.effect)?;

        service.external_failure(operation, Error::Closed)?;
        let len = service
            .next_client_output_len(client)?
            .ok_or(Error::NotReady)?;
        let cursor = service.client_cursor;
        let serial = service.domain.next.get();
        bytes.fill(0xa5);
        assert!(matches!(
            service.prepare_client(client, &mut bytes[..len - 1]),
            Err(Error::Capacity)
        ));
        assert_eq!(bytes[..len], [0xa5; 128][..len]);
        assert_eq!(service.client_cursor, cursor);
        assert_eq!(service.domain.next.get(), serial);
        assert_eq!(service.next_client_output_len(client)?, Some(len));
        let ready = service
            .prepare_client(client, &mut bytes[..len])?
            .ok_or(Error::NotReady)?;
        assert_eq!(ready.bytes.len(), len);
        assert!(matches!(
            Response::decode(ready.bytes)?,
            Response::Result {
                request_id: 1,
                status: wire::FAILURE,
                ..
            }
        ));
        settle(service, ready.effect)?;
        assert_eq!(service.next_client_output_len(client)?, None);
        Ok(())
    })
}

fn credit<'id>(service: &mut Service<'id, '_, '_>, operation: Operation<'id>) -> Result<(), Error> {
    if let Some(delivery) = service.receive_ready(operation)? {
        service.receive_done(delivery)?;
    }
    Ok(())
}
fn peer_step<'a, 'b>(
    from: &mut Service<'a, '_, '_>,
    operation: Operation<'a>,
    to: &mut Service<'b, '_, '_>,
    source: PeerSource<'b>,
) -> Result<bool, Error> {
    let mut bytes = [0; 1024];
    let Some(prepared) = from.prepare_peer(operation, &mut bytes)? else {
        return Ok(false);
    };
    let effect = prepared.effect;
    let frame = prepared.bytes;
    settle(from, effect)?;
    to.receive_peer(source, frame, 2)?;
    credit(to, source.operation())?;
    Ok(true)
}
#[derive(Default)]
struct Results {
    added: u32,
    removed: u32,
    done: bool,
    current_size: u64,
}
fn result_step<'id>(
    service: &mut Service<'id, '_, '_>,
    client: Client<'id>,
    observed: &mut Results,
) -> Result<bool, Error> {
    let mut bytes = [0; 1024];
    let Some(prepared) = service.prepare_client(client, &mut bytes)? else {
        return Ok(false);
    };
    let effect = prepared.effect;
    let Response::Result {
        current_size,
        status,
        element_type,
        data,
        ..
    } = Response::decode(prepared.bytes)?
    else {
        return Err(Error::Conflict);
    };
    observed.current_size = current_size;
    if status == wire::DONE {
        assert!(data.is_empty());
        assert!(!observed.done);
        observed.done = true;
    } else {
        assert_eq!(data.len(), 1);
        assert_eq!(element_type, 0x1234);
        let bit = 1 << u32::from(data[0] - b'a');
        if status == wire::ADD_LOCAL {
            assert_eq!(observed.added & bit, 0);
            observed.added |= bit;
        } else {
            assert_eq!(status, wire::DEL_LOCAL);
            assert_eq!(observed.removed & bit, 0);
            observed.removed |= bit;
        }
    }
    settle(service, effect)?;
    Ok(true)
}
fn element(data: &[u8]) -> Element<'_> {
    Element {
        element_type: 0x1234,
        data,
    }
}

#[test]
fn element_identity_uses_full_hash_and_survives_bucket_removal() -> Result<(), Error> {
    let client = Reference {
        index: 0,
        serial: 1,
    };
    let mut left = SetState::new(2, client)?;
    let mut right = SetState::new(6, client)?;
    let mut bytes = [[0; 1]; 4];
    let mut slots = bytes.each_mut().map(|body| ElementSlot::new(body));
    let mut elements = ElementTable::new(&mut slots)?;
    let hash = |tag| {
        let mut hash = [0; 64];
        hash[63] = tag;
        hash
    };

    // These digests share a bucket but have distinct complete keys.
    assert!(elements.add(&mut left, element(b"a"), hash(1))?);
    assert!(elements.add(&mut left, element(b"b"), hash(2))?);
    assert!(elements.add(&mut left, element(b"c"), hash(3))?);
    assert!(elements.add(&mut right, element(b"a"), hash(1))?);
    assert!(!elements.add(&mut left, element(b"a"), hash(1))?);
    assert_eq!(
        elements.add(&mut left, element(b"x"), hash(1)),
        Err(Error::Conflict)
    );

    assert!(elements.remove(&mut left, element(b"b"), &hash(2))?);
    assert!(!elements.remove(&mut left, element(b"b"), &hash(2))?);
    assert!(!elements.add(&mut left, element(b"a"), hash(1))?);
    assert!(!elements.add(&mut left, element(b"c"), hash(3))?);
    assert!(elements.add(&mut left, element(b"d"), hash(4))?);
    elements.release_set(&mut left);
    assert!(!elements.add(&mut right, element(b"a"), hash(1))?);
    assert!(elements.live(&right).eq([element(b"a")]));
    Ok(())
}

#[test]
fn ordered_live_rows_survive_interleaved_removal_and_set_release() -> Result<(), Error> {
    const ROWS: usize = 64;
    let client = Reference {
        index: 0,
        serial: 1,
    };
    let mut left = SetState::new(2, client)?;
    let mut right = SetState::new(3, client)?;
    let mut backing = [[0; ROWS]; ROWS];
    let mut capacity = 0;
    let mut slots = backing.each_mut().map(|bytes| {
        capacity += 1;
        ElementSlot::new(&mut bytes[..capacity])
    });
    let mut elements = ElementTable::new(&mut slots)?;
    let bytes = [0xab; ROWS];
    let item = |row| element(&bytes[..row + 1]);
    let digest = |row| {
        let mut digest = [0; 64];
        digest[0] = row as u8;
        digest
    };

    // Exact slot capacities place the two sets in alternate rows, inserted out of order.
    for step in 0..ROWS {
        let row = step * 31 % ROWS;
        let set = if row.is_multiple_of(2) {
            &mut left
        } else {
            &mut right
        };
        assert!(elements.add(set, item(row), digest(row))?);
    }
    let mut buffer = [0; OperationSlot::membership_bytes(ROWS)];
    let mut snapshot = crate::membership::Membership::borrowed(&mut buffer);
    let captured = elements.snapshot(&left, &mut snapshot, ResultMode::Intersection)?;
    assert_eq!(captured.count, ROWS as u32 / 2);
    for step in 0..ROWS {
        let row = step * 15 % ROWS;
        if row.is_multiple_of(6) {
            assert!(elements.remove(&mut left, item(row), &digest(row))?);
        }
    }
    elements.release_set(&mut right);
    assert!(elements.live(&right).next().is_none());
    assert!(elements.add(&mut right, item(1), digest(1))?);
    assert!(elements.live(&right).map(|item| item.data.len()).eq([2]));
    assert!(
        elements
            .live(&left)
            .map(|item| item.data.len())
            .eq((0..ROWS)
                .step_by(2)
                .filter(|row| !row.is_multiple_of(6))
                .map(|row| row + 1))
    );
    assert!(snapshot.members().eq((0..ROWS).step_by(2)));
    elements.retire_snapshot(&snapshot)?;
    assert!(elements.add(&mut left, item(0), digest(0))?);
    assert_eq!(
        elements.live(&left).next().map(|item| item.data.len()),
        Some(1)
    );
    Ok(())
}

#[test]
fn mixed_element_slots_keep_row_order_and_wait_for_all_snapshots() -> Result<(), Error> {
    let mut domain = Instance::new();
    let mut clients = [ClientSlot::new()];
    let mut sets = [SetSlot::new()];
    let (mut wide, mut first, mut medium, mut second, mut tiny) =
        ([0; 12], [0; 4], [0; 6], [0; 4], [0; 2]);
    let mut slots = [
        ElementSlot::new(&mut wide),
        ElementSlot::new(&mut first),
        ElementSlot::new(&mut medium),
        ElementSlot::new(&mut second),
        ElementSlot::new(&mut tiny),
    ];
    let mut backing = [([0; OperationSlot::membership_bytes(5)], [0; 16]); 2];
    let mut operations = backing
        .each_mut()
        .map(|(membership, bloom)| OperationSlot::new(membership, bloom, &mut []));
    let mut service = Service::new(
        &mut domain,
        &mut clients,
        &mut sets,
        &mut [],
        &mut slots,
        &mut operations,
        Limits::default(),
    )?;

    let client = service.attach()?;
    let set = service.create(client)?;
    let wide = element(b"oversize");
    let first = element(b"aaa");
    let second = element(b"bbb");
    let medium = element(b"middle");
    let tiny = element(b"z");
    for item in [first, second, medium, wide, tiny] {
        assert!(service.add(set, item)?);
    }
    assert!(
        service
            .elements(set)?
            .eq([wide, first, medium, second, tiny])
    );

    let evaluate = Evaluation {
        peer: [2; 32],
        app_id: [9; 64],
        mode: ResultMode::Intersection,
        context: None,
        deadline: 1000,
    };
    let left = service.evaluate(set, 1, evaluate)?;
    let right = service.evaluate(set, 2, evaluate)?;
    let replacement = element(b"replacement");
    assert!(service.remove(set, wide)?);
    assert_eq!(service.add(set, replacement), Err(Error::Capacity));
    assert!(service.add(set, wide)?);
    assert!(!service.add(set, wide)?);

    service.release_set(set)?;
    let next = service.create(client)?;
    assert_eq!(service.add(next, wide), Err(Error::Capacity));
    service.cancel(left)?;
    service.retire(left)?;
    assert_eq!(service.add(next, replacement), Err(Error::Capacity));
    service.cancel(right)?;
    service.retire(right)?;
    assert!(service.add(next, replacement)?);
    assert!(service.add(next, first)?);
    assert!(service.elements(next)?.eq([replacement, first]));
    Ok(())
}

#[test]
fn official_roundtrip_snapshot_full_delta_and_empty_intersection() -> Result<(), Error> {
    // The C RESULT's unpacked u64 is an explicit local ABI choice, never guessed.
    let response = Response::Result {
        current_size: 0x0102_0304_0506_0708,
        request_id: 0x1122_3344,
        status: wire::ADD_LOCAL,
        element_type: 0x1234,
        data: b"x",
    };
    for layout in [wire::ResultLayout::Aligned24, wire::ResultLayout::Packed20] {
        let mut bytes = [0xa5; 25];
        let n = response.encode_with_layout(&mut bytes, layout)?;
        assert_eq!(n, layout.prefix() + 1);
        assert_eq!(Response::decode_with_layout(&bytes[..n], layout)?, response);
        assert_eq!(&bytes[n - 3..n - 1], &[0x12, 0x34]);
        if layout == wire::ResultLayout::Aligned24 {
            assert_eq!(&bytes[4..8], &[0; 4]);
            assert_eq!(&bytes[8..16], &0x0102_0304_0506_0708_u64.to_be_bytes());
        }
    }
    with_service(|a| {
        with_service(|b| {
            let ac = a.attach()?;
            let aset = a.create(ac)?;
            let padding_client = a.attach()?;
            let padding = a.create(padding_client)?;
            for index in 0..15 {
                assert!(a.add(padding, element(&[index]))?);
            }
            for value in [b"a", b"b", b"c"] {
                assert!(a.add(aset, element(value))?);
            }
            let bc = b.attach()?;
            let bset = b.create(bc)?;
            for value in [b"b", b"c", b"d", b"e"] {
                assert!(b.add(bset, element(value))?);
            }
            let listener_client = b.attach()?;
            let listener = b.listen(listener_client, [9; 64])?;
            let port = b.bind_listener(listener)?;
            let context = [0, 4, 0x12, 0x34];
            let ao = a.evaluate(
                aset,
                11,
                Evaluation {
                    peer: [2; 32],
                    app_id: [9; 64],
                    mode: ResultMode::Intersection,
                    context: Some(&context),
                    deadline: 1000,
                },
            )?;
            // The selected rows span two bitmap words above the start of the
            // table. Recycling a lower row or removing a member leaves them live.
            a.release_set(padding)?;
            assert!(a.remove(aset, element(b"b"))?);
            assert!(a.add(aset, element(b"x"))?);
            assert_eq!(a.elements(aset)?.count(), 3);
            let asource = a.bind_peer(ao, [2; 32])?;
            let bsource = b.incoming(port, [1; 32], 0)?;
            let bo = bsource.operation();
            assert!(peer_step(a, ao, b, bsource)?);
            assert!(b.receive_ready(bo)?.is_none());
            let mut bytes = [0; 128];
            let suggestion = b
                .prepare_client(listener_client, &mut bytes)?
                .ok_or(Error::NotReady)?;
            let Response::Request {
                accept_id,
                peer,
                context: incoming_context,
            } = Response::decode(suggestion.bytes)?
            else {
                return Err(Error::Conflict);
            };
            assert_eq!(peer, [1; 32]);
            assert_eq!(incoming_context, Some(context.as_slice()));
            assert_eq!(b.suggested(accept_id), Some(bo));
            let effect = suggestion.effect;
            assert_eq!(
                b.accept(bset, bo, 22, ResultMode::Removed, 1000),
                Err(Error::NotReady)
            );
            b.reject_prepared(effect)?;
            let suggestion = b
                .prepare_client(listener_client, &mut bytes)?
                .ok_or(Error::NotReady)?;
            assert_eq!(
                Response::decode(suggestion.bytes)?,
                Response::Request {
                    accept_id,
                    peer,
                    context: Some(&context),
                }
            );
            settle(b, suggestion.effect)?;
            b.accept(bset, bo, 22, ResultMode::Removed, 1000)?;
            credit(b, bo)?;
            let mut rng = Random(0x3245_6789);
            let mut ar = Results::default();
            let mut br = Results::default();
            for _ in 0..128 {
                a.progress_next(&mut rng)?;
                b.progress_next(&mut rng)?;
                peer_step(a, ao, b, bsource)?;
                peer_step(b, bo, a, asource)?;
                result_step(a, ac, &mut ar)?;
                result_step(b, bc, &mut br)?;
                if b.close_required() == Some(bsource) {
                    let loss = b.peer_lost(bsource, Error::Closed)?;
                    assert!(loss.expected);
                    let loss = a.peer_lost(asource, Error::Closed)?;
                    assert!(loss.expected);
                } else if a.close_required() == Some(asource) {
                    assert!(a.peer_lost(asource, Error::Closed)?.expected);
                    assert!(b.peer_lost(bsource, Error::Closed)?.expected);
                }
                if ar.done && br.done {
                    break;
                }
            }
            assert!(ar.done && br.done);
            assert_eq!(ar.added, (1 << 1) | (1 << 2)); // b and c from the snapshot.
            assert_eq!(ar.removed, 0);
            assert_eq!(br.removed, (1 << 3) | (1 << 4));
            assert_eq!(br.added, 0);
            assert_eq!((ar.current_size, br.current_size), (2, 2));
            a.retire(ao)?;
            b.retire(bo)?;
            assert_eq!(a.operation_info(ao).err(), Some(Error::StaleGeneration));
            // Empty sets use an ordinary all-zero Bloom, avoiding C's zero divide.
            a.release_set(aset)?;
            b.release_set(bset)?;
            let aset = a.create(ac)?;
            let bset = b.create(bc)?;
            let ao = a.evaluate(
                aset,
                33,
                Evaluation {
                    peer: [2; 32],
                    app_id: [9; 64],
                    mode: ResultMode::Intersection,
                    context: None,
                    deadline: 1000,
                },
            )?;
            let asource = a.bind_peer(ao, [2; 32])?;
            let bsource = b.incoming(port, [1; 32], 0)?;
            let bo = bsource.operation();
            peer_step(a, ao, b, bsource)?;
            let suggestion = b
                .prepare_client(listener_client, &mut bytes)?
                .ok_or(Error::NotReady)?;
            assert!(matches!(
                Response::decode(suggestion.bytes)?,
                Response::Request { context: None, .. }
            ));
            settle(b, suggestion.effect)?;
            b.accept(bset, bo, 44, ResultMode::Intersection, 1000)?;
            credit(b, bo)?;
            let mut ar = Results::default();
            let mut br = Results::default();
            for _ in 0..16 {
                a.progress_next(&mut rng)?;
                b.progress_next(&mut rng)?;
                peer_step(a, ao, b, bsource)?;
                peer_step(b, bo, a, asource)?;
                result_step(a, ac, &mut ar)?;
                result_step(b, bc, &mut br)?;
                if a.close_required() == Some(asource) || b.close_required() == Some(bsource) {
                    assert!(a.peer_lost(asource, Error::Closed)?.expected);
                    assert!(b.peer_lost(bsource, Error::Closed)?.expected);
                }
                if ar.done && br.done {
                    break;
                }
            }
            assert!(ar.done && br.done);
            assert_eq!((ar.added, br.added), (0, 0));
            a.retire(ao)?;
            b.retire(bo)
        })
    })
}

#[test]
fn original_effect_cancel_loss_port_rebind_and_bloom_fragment_validation() -> Result<(), Error> {
    with_service(|service| {
        let client = service.attach()?;
        let set = service.create(client)?;
        service.add(set, element(b"a"))?;
        let spec = Evaluation {
            peer: [2; 32],
            app_id: [9; 64],
            mode: ResultMode::Removed,
            context: None,
            deadline: 1000,
        };
        let first = service.evaluate(set, 1, spec)?;
        assert_eq!(
            service.bind_peer(first, [3; 32]),
            Err(Error::Authentication)
        );
        let source = service.bind_peer(first, [2; 32])?;
        let mut bytes = [0; 1024];
        let prepared = service
            .prepare_peer(first, &mut bytes)?
            .ok_or(Error::NotReady)?;
        let effect = prepared.effect;
        assert_eq!(service.written(effect), Err(Error::InvalidInput));
        service.cancel(first)?;
        assert_eq!(service.can_queue(effect), Err(Error::Closed));
        service.reject_prepared(effect)?;
        let loss = service.peer_lost(source, Error::Closed)?;
        assert!(loss.expected && !loss.exposed && loss.pending.is_none());
        service.retire(first)?;
        assert_eq!(service.queued(effect), Err(Error::StaleGeneration));
        let next = service.evaluate(set, 2, spec)?;
        let source = service.bind_peer(next, [2; 32])?;
        let prepared = service
            .prepare_peer(next, &mut bytes)?
            .ok_or(Error::NotReady)?;
        let effect = prepared.effect;
        service.queued(effect)?;
        service.exposed(effect)?;
        service.cancel(next)?;
        assert_eq!(service.reject_prepared(effect), Err(Error::WouldBlock));
        assert_eq!(service.unsent(effect), Err(Error::WouldBlock));
        let loss = service.peer_lost(source, Error::Io)?;
        assert_eq!(loss.pending, Some(effect));
        assert!(loss.queued && loss.exposed && loss.expected);
        assert_eq!(loss.reason, Error::Io);
        service.retire(next)?;
        assert_eq!(service.written(effect), Err(Error::StaleGeneration));
        let third = service.evaluate(set, 3, spec)?;
        let source = service.bind_peer(third, [2; 32])?;
        let prepared = service
            .prepare_peer(third, &mut bytes)?
            .ok_or(Error::NotReady)?;
        settle(service, prepared.effect)?;
        // Real split receive state retains the bytes and validates every header.
        let mut part = [0; 128];
        let len = PeerMessage::Bloom {
            element_count: 1,
            element_xor: [4; 64],
            mutator: 1,
            total_length: 8,
            bits_per_element: 1,
            data: &[0; 4],
        }
        .encode(&mut part)?;
        let delivery = service.receive_peer(source, &part[..len], 1)?;
        assert_eq!(service.receive_ready(third)?, Some(delivery));
        assert_eq!(
            service.receive_peer(source, &part[..len], 1),
            Err(Error::WouldBlock)
        );
        service.receive_done(delivery)?;
        let len = PeerMessage::Bloom {
            element_count: 1,
            element_xor: [5; 64], // Header substitution in the same filter.
            mutator: 1,
            total_length: 8,
            bits_per_element: 1,
            data: &[0; 4],
        }
        .encode(&mut part)?;
        assert_eq!(
            service.receive_peer(source, &part[..len], 1),
            Err(Error::Conflict)
        );
        assert_eq!(service.operation_info(third)?.phase, Phase::Failed);
        assert!(service.receive_ready(third)?.is_none());
        let output = service
            .prepare_client(client, &mut bytes)?
            .ok_or(Error::NotReady)?;
        assert!(matches!(
            Response::decode(output.bytes)?,
            Response::Result {
                request_id: 3,
                status: wire::FAILURE,
                ..
            }
        ));
        settle(service, output.effect)?;
        service.peer_lost(source, Error::Closed)?;
        service.retire(third)?;
        let listener_client = service.attach()?;
        let listener = service.listen(listener_client, [9; 64])?;
        let old_port = service.bind_listener(listener)?;
        service.unbind_listener(old_port)?;
        let port = service.bind_listener(listener)?;
        assert_ne!(old_port, port);
        assert_eq!(
            service.incoming(old_port, [2; 32], 0),
            Err(Error::StaleGeneration)
        );
        let source = service.incoming(port, [2; 32], 0)?;
        assert_eq!(service.expire(60_000_000), 1);
        assert_eq!(service.close_required(), Some(source));
        service.peer_lost(source, Error::Deadline)?;
        service.retire(source.operation())?;
        let Dispatch::Operation(unknown) = service.dispatch(
            client,
            Request::Accept {
                accept_id: 0xffff,
                request_id: 4,
                return_intersection: 1,
            },
            1000,
        )?
        else {
            return Err(Error::Conflict);
        };
        let prepared = service
            .prepare_client(client, &mut bytes)?
            .ok_or(Error::NotReady)?;
        assert!(matches!(
            Response::decode(prepared.bytes)?,
            Response::Result {
                request_id: 4,
                status: wire::FAILURE,
                ..
            }
        ));
        let effect = prepared.effect;
        service.queued(effect)?;
        service.exposed(effect)?;
        let loss = service.detach(client, Error::Io)?;
        assert_eq!(loss.pending, Some(effect));
        assert!(loss.queued && loss.exposed);
        service.retire(unknown)?;
        assert_eq!(service.written(effect), Err(Error::StaleGeneration));
        let replacement = service.attach()?;
        assert_ne!(replacement, client);
        assert_eq!(service.set(client), Err(Error::StaleGeneration));
        assert_eq!(service.close_listener(listener)?, Some(port));
        Ok(())
    })
}

#[test]
fn fragmented_bloom_keeps_both_halves_until_reduction() -> Result<(), Error> {
    use gnunet_block::{BlockType, bloom::BloomGroup};

    with_service(|service| {
        let client = service.attach()?;
        let set = service.create(client)?;
        for value in [b"a", b"b", b"c"] {
            service.add(set, element(value))?;
        }
        let operation = service.evaluate(
            set,
            1,
            Evaluation {
                peer: [2; 32],
                app_id: [9; 64],
                mode: ResultMode::Intersection,
                context: None,
                deadline: 1000,
            },
        )?;
        let source = service.bind_peer(operation, [2; 32])?;
        let index = service.op_ref(operation)?.index;
        let mut frame = [0; 1024];
        let request = service
            .prepare_peer(operation, &mut frame)?
            .ok_or(Error::NotReady)?;
        settle(service, request.effect)?;

        // Each half contains one member, with no false positive for c, on both byte orders.
        let native = service.limits.native;
        let a = element_hash(element(b"a"), native)?;
        let b = element_hash(element(b"b"), native)?;
        let mut element_xor = a;
        xor(&mut element_xor, &b);
        let mut bloom = [0; 16];
        let mut filter =
            BloomGroup::borrow_existing(&mut bloom, BlockType::SETI_TEST, 1, 7, native)?;
        assert!(!filter.test_and_set(&a));
        assert!(!filter.test_and_set(&b));
        assert!(!filter.contains(&element_hash(element(b"c"), native)?));
        let total_length = u32::try_from(bloom.len()).map_err(|_| Error::TooLarge)?;
        for (part, data) in bloom.as_chunks::<8>().0.iter().enumerate() {
            assert!(data.iter().any(|&byte| byte != 0));
            let size = PeerMessage::Bloom {
                element_count: 2,
                element_xor,
                mutator: 7,
                total_length,
                bits_per_element: 1,
                data,
            }
            .encode(&mut frame)?;
            service.receive_peer(source, &frame[..size], 1)?;
            credit(service, operation)?;
            if part == 0 {
                assert_eq!(service.operations[index].bloom.as_slice(), data);
                assert_eq!(service.operation_info(operation)?.phase, Phase::CountSent);
                assert_eq!(service.next_client_output_len(client)?, None);
            }
        }

        assert!(service.operations[index].bloom.as_slice().is_empty());
        assert_eq!(service.operation_info(operation)?.phase, Phase::SendingDone);
        let mut observed = Results::default();
        assert!(result_step(service, client, &mut observed)?);
        assert!(result_step(service, client, &mut observed)?);
        assert_eq!(observed.added, 0b11);
        assert_eq!(observed.current_size, 2);
        Ok(())
    })
}

#[test]
fn earlier_removal_survives_settlement_of_a_later_result() -> Result<(), Error> {
    use gnunet_block::{BlockType, bloom::BloomGroup};

    // The short gap uses a dense bitmap; the long gap uses numbered groups.
    for (gap, was_written) in [(15, true), (15, false), (63, true), (63, false)] {
        with_service(|service| {
            let client = service.attach()?;
            let set = service.create(client)?;
            service.add(set, element(b"a"))?;
            let filler = service.attach()?;
            let filler_set = service.create(filler)?;
            for byte in 0..gap {
                service.add(filler_set, element(&[byte]))?;
            }
            service.add(set, element(b"b"))?;
            let operation = service.evaluate(
                set,
                1,
                Evaluation {
                    peer: [2; 32],
                    app_id: [9; 64],
                    mode: ResultMode::Removed,
                    context: None,
                    deadline: 1000,
                },
            )?;
            let source = service.bind_peer(operation, [2; 32])?;
            let mut peer = [0; 128];
            let request = service
                .prepare_peer(operation, &mut peer)?
                .ok_or(Error::NotReady)?;
            settle(service, request.effect)?;
            assert_eq!(service.next_client_output_len(client)?, None);

            let native = service.limits.native;
            let mut bloom = [0; 16];
            let mut filter =
                BloomGroup::borrow_existing(&mut bloom, BlockType::SETI_TEST, 1, 7, native)?;
            filter.test_and_set(&element_hash(element(b"a"), native)?);
            assert!(!filter.contains(&element_hash(element(b"b"), native)?));
            let size = PeerMessage::Bloom {
                element_count: 2,
                element_xor: [0; 64],
                mutator: 7,
                total_length: 16,
                bits_per_element: 1,
                data: &bloom,
            }
            .encode(&mut peer)?;
            service.receive_peer(source, &peer[..size], 1)?;
            credit(service, operation)?;

            let mut ipc = [0; 64];
            assert!(matches!(
                service.prepare_client(client, &mut []),
                Err(Error::Capacity)
            ));
            let later = service
                .prepare_client(client, &mut ipc)?
                .ok_or(Error::NotReady)?;
            service.queued(later.effect)?;
            if was_written {
                service.exposed(later.effect)?;
            }
            assert!(service.progress(operation, &mut Random(7))?);
            let reply = service
                .prepare_peer(operation, &mut peer)?
                .ok_or(Error::NotReady)?;
            settle(service, reply.effect)?;
            let size = PeerMessage::Bloom {
                element_count: 0,
                element_xor: [0; 64],
                mutator: 8,
                total_length: 8,
                bits_per_element: 1,
                data: &[0; 8],
            }
            .encode(&mut peer)?;
            service.receive_peer(source, &peer[..size], 2)?;
            credit(service, operation)?;
            assert_eq!(service.next_client_output_len(client)?, None);
            assert_eq!(service.next_peer_output_len(operation)?, None);
            assert_eq!(Response::decode(later.bytes)?, removed_result(1, b"b"));
            if was_written {
                service.written(later.effect)?;
            } else {
                service.unsent(later.effect)?;
            }

            for data in [b"a", b"b"]
                .into_iter()
                .take(if was_written { 1 } else { 2 })
            {
                let result = service
                    .prepare_client(client, &mut ipc)?
                    .ok_or(Error::NotReady)?;
                assert_eq!(Response::decode(result.bytes)?, removed_result(0, data));
                settle(service, result.effect)?;
            }
            assert_eq!(service.next_client_output_len(client)?, None);
            assert!(service.next_peer_output_len(operation)?.is_some());
            Ok(())
        })?;
    }
    Ok(())
}

const fn removed_result(size: u64, data: &[u8]) -> Response<'_> {
    Response::Result {
        current_size: size,
        request_id: 1,
        status: wire::DEL_LOCAL,
        element_type: 0x1234,
        data,
    }
}

#[test]
fn expired_bloom_releases_storage_while_the_original_write_can_settle() -> Result<(), Error> {
    with_service(|service| {
        let client = service.attach()?;
        let set = service.create(client)?;
        service.add(set, element(b"a"))?;
        let operation = service.evaluate(
            set,
            1,
            Evaluation {
                peer: [2; 32],
                app_id: [9; 64],
                mode: ResultMode::Intersection,
                context: None,
                deadline: 1000,
            },
        )?;
        let source = service.bind_peer(operation, [2; 32])?;
        let mut bytes = [0; 1024];
        let request = service
            .prepare_peer(operation, &mut bytes)?
            .ok_or(Error::NotReady)?;
        settle(service, request.effect)?;
        let n = PeerMessage::ElementInfo { element_count: 2 }.encode(&mut bytes)?;
        service.receive_peer(source, &bytes[..n], 1)?;
        credit(service, operation)?;
        assert!(service.progress(operation, &mut Random(7))?);
        let index = service.op_ref(operation)?.index;
        assert!(!service.operations[index].bloom.as_slice().is_empty());
        let prepared = service
            .prepare_peer(operation, &mut bytes)?
            .ok_or(Error::NotReady)?;
        service.queued(prepared.effect)?;
        service.exposed(prepared.effect)?;

        assert_eq!(service.expire(1000), 1);
        assert!(service.operations[index].bloom.as_slice().is_empty());
        assert!(matches!(
            PeerMessage::decode(prepared.bytes)?,
            PeerMessage::Bloom { .. }
        ));
        service.written(prepared.effect)?;
        assert_eq!(service.operation_info(operation)?.phase, Phase::Failed);
        assert_eq!(service.close_required(), Some(source));
        Ok(())
    })
}

// These are pure transition cases for the normal fixed-C message roles below.
// They do not run a C daemon, CADET, a native socket, a key or an entropy source.
fn settle_empty_bloom<'id>(
    service: &mut Service<'id, '_, '_>,
    operation: Operation<'id>,
) -> Result<(), Error> {
    let mut bytes = [0; 1024];
    let prepared = service
        .prepare_peer(operation, &mut bytes)?
        .ok_or(Error::NotReady)?;
    let PeerMessage::Bloom {
        element_count,
        element_xor,
        total_length,
        bits_per_element,
        data,
        ..
    } = PeerMessage::decode(prepared.bytes)?
    else {
        return Err(Error::Conflict);
    };
    assert_eq!(element_count, 0);
    assert_eq!(element_xor, [0; 64]);
    assert_eq!(total_length, 8);
    assert_eq!(bits_per_element, 1);
    assert_eq!(data, &[0; 8]);
    let effect = prepared.effect;
    settle(service, effect)
}

#[test]
fn empty_c_initiator_gets_standard_bloom_from_nonempty_acceptor() -> Result<(), Error> {
    for mode in [ResultMode::Intersection, ResultMode::Removed] {
        with_service(|service| {
            let client = service.attach()?;
            let set = service.create(client)?;
            service.add(set, element(b"a"))?;
            service.add(set, element(b"b"))?;
            let listener_client = service.attach()?;
            let listener = service.listen(listener_client, [9; 64])?;
            let port = service.bind_listener(listener)?;
            let source = service.incoming(port, [1; 32], 0)?;
            let operation = source.operation();
            // Fixed C's empty set sends count0 and enters PHASE_COUNT_SENT.
            let mut bytes = [0; 1024];
            let n = PeerMessage::OperationRequest {
                element_count: 0,
                app_id: [0; 64],
                context: None,
            }
            .encode(&mut bytes)?;
            service.receive_peer(source, &bytes[..n], 1)?;
            let prepared = service
                .prepare_client(listener_client, &mut bytes)?
                .ok_or(Error::NotReady)?;
            assert!(matches!(
                Response::decode(prepared.bytes)?,
                Response::Request { .. }
            ));
            let effect = prepared.effect;
            settle(service, effect)?;
            service.accept(set, operation, 41, mode, 1000)?;
            credit(service, operation)?;
            // Live mutations do not replace the original a/b snapshot.
            assert!(service.remove(set, element(b"a"))?);
            assert!(service.add(set, element(b"c"))?);
            assert_eq!(service.elements(set)?.count(), 2);
            assert!(service.progress(operation, &mut Random(0x1234_5678))?);
            settle_empty_bloom(service, operation)?;
            let mut observed = Results::default();
            for _ in 0..4 {
                if !result_step(service, client, &mut observed)? {
                    break;
                }
            }
            assert!(!observed.done);
            assert_eq!(observed.added, 0);
            assert_eq!(
                observed.removed,
                if mode == ResultMode::Removed { 3 } else { 0 }
            );
            // The normal C BF receiver now returns agreement, not ELEMENT_INFO.
            let n = PeerMessage::Done {
                element_count: 0,
                element_xor: [0; 64],
            }
            .encode(&mut bytes)?;
            service.receive_peer(source, &bytes[..n], 2)?;
            credit(service, operation)?;
            assert!(service.peer_lost(source, Error::Closed)?.expected);
            for _ in 0..4 {
                if !result_step(service, client, &mut observed)? {
                    break;
                }
            }
            assert!(observed.done);
            assert_eq!(observed.current_size, 0);
            assert_eq!(observed.added, 0);
            assert_eq!(
                observed.removed,
                if mode == ResultMode::Removed { 3 } else { 0 }
            );
            assert_eq!(service.elements(set)?.count(), 2);
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn empty_rust_initiator_accepts_nonempty_c_count_then_agreement() -> Result<(), Error> {
    for mode in [ResultMode::Intersection, ResultMode::Removed] {
        with_service(|service| {
            let client = service.attach()?;
            let set = service.create(client)?;
            let operation = service.evaluate(
                set,
                42,
                Evaluation {
                    peer: [2; 32],
                    app_id: [9; 64],
                    mode,
                    context: None,
                    deadline: 1000,
                },
            )?;
            // A later local insertion cannot change the original empty query.
            service.add(set, element(b"a"))?;
            let source = service.bind_peer(operation, [2; 32])?;
            let mut bytes = [0; 1024];
            let prepared = service
                .prepare_peer(operation, &mut bytes)?
                .ok_or(Error::NotReady)?;
            assert!(matches!(
                PeerMessage::decode(prepared.bytes)?,
                PeerMessage::OperationRequest {
                    element_count: 0,
                    ..
                }
            ));
            let effect = prepared.effect;
            settle(service, effect)?;
            // Fixed C's larger acceptor replies with ELEMENT_INFO first.
            let n = PeerMessage::ElementInfo { element_count: 2 }.encode(&mut bytes)?;
            service.receive_peer(source, &bytes[..n], 1)?;
            credit(service, operation)?;
            assert!(service.progress(operation, &mut Random(0x8765_4321))?);
            settle_empty_bloom(service, operation)?;
            let mut observed = Results::default();
            assert!(!result_step(service, client, &mut observed)?);
            assert!(!observed.done);
            let n = PeerMessage::Done {
                element_count: 0,
                element_xor: [0; 64],
            }
            .encode(&mut bytes)?;
            service.receive_peer(source, &bytes[..n], 2)?;
            credit(service, operation)?;
            assert!(service.peer_lost(source, Error::Closed)?.expected);
            for _ in 0..2 {
                if !result_step(service, client, &mut observed)? {
                    break;
                }
            }
            assert!(observed.done);
            assert_eq!(observed.current_size, 0);
            assert_eq!(observed.added, 0);
            assert_eq!(observed.removed, 0);
            assert_eq!(service.elements(set)?.count(), 1);
            Ok(())
        })?;
    }
    Ok(())
}

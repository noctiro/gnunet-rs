//! Actual service/codec/peer ownership transitions with explicit modeled host
//! completions; these cases do not claim native or C interoperability evidence.
use super::*;
use crate::{union::Phase, zlib::Zlib};

fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Conflict) }
}
fn request(
    service: &mut Service,
    client: &Client,
    value: Request<'_>,
) -> Result<Option<Operation>, Error> {
    let mut bytes = alloc::vec![0; value.encoded_len(service.abi)?];
    value.encode(service.abi, &mut bytes)?;
    service.receive_client(client, &bytes, 1, 100)
}
fn peer(value: Peer<'_>, abi: Abi) -> Result<Vec<u8>, Error> {
    let mut bytes = alloc::vec![0; value.encoded_len()?];
    value.encode(abi, &mut bytes)?;
    Ok(bytes)
}
fn incoming(service: &mut Service) -> Result<(Client, Client, Operation, u32), Error> {
    let listener = service.connect()?;
    let client = service.connect()?;
    let _operation = request(
        service,
        &listener,
        Request::Listen {
            reserved: 0,
            app: [4; 64],
        },
    )?;
    check(
        matches!(service.next_effect(), Some(Effect::Listen { client: original, .. }) if original == listener),
    )?;
    service.listener_ready(&listener, Ok(()))?;
    let _operation = request(service, &client, Request::Create)?;
    let _operation = request(
        service,
        &client,
        Request::Add(wire::Element {
            kind: 7,
            data: b"original",
        }),
    )?;
    let context = [0, 4, 0, 99];
    let first = peer(
        Peer::Operation {
            count: 17,
            app: [4; 64],
            context: Some(wire::ApplicationContext::new(&context)?),
        },
        service.abi,
    )?;
    let operation = service.incoming(&listener, [5; 32], &first, 1, 100)?;
    let notice = service.next_incoming()?.ok_or(Error::NotReady)?;
    check(notice.operation == operation)?;
    check(
        matches!(notice.response(), Response::Incoming { context: Some(actual), .. } if actual == context),
    )?;
    check(service.next_incoming()?.is_none())?;
    Ok((listener, client, operation, notice.incoming))
}
fn close_sources(service: &mut Service, listener: &Client, client: &Client) -> Result<(), Error> {
    service.client_closed(client)?;
    service.client_closed(listener)?;
    check(
        matches!(service.next_effect(), Some(Effect::Unlisten { client: original, .. }) if original == *listener),
    )?;
    service.listener_closed(listener)?;
    check(service.is_quiescent())
}

#[test]
fn connected_request_keeps_original_snapshot_context_and_lease() -> Result<(), Error> {
    let abi = Abi::native();
    let mut service = Service::new(Limits::default(), abi)?;
    let client = service.connect()?;
    service.create(&client)?;
    let context = [0, 5, 0, 99, 7];
    let evaluate = Evaluate {
        request: 1,
        peer: [5; 32],
        app: [4; 64],
        options: Options::default(),
        context: Some(wire::ApplicationContext::new(&context)?),
    };
    let operation = service.evaluate(&client, evaluate, 1, 100)?;
    check(service.connected(&operation, evaluate.peer) == Err(Error::Stale))?;
    check(
        matches!(service.next_effect(), Some(Effect::Open { operation: original, peer, app })
        if original == operation && peer == evaluate.peer && app == evaluate.app),
    )?;
    service.add(
        &client,
        wire::Element {
            kind: 7,
            data: b"added during open",
        },
    )?;
    service.connected(&operation, evaluate.peer)?;
    let Some(Effect::Send {
        operation: original,
        transmission,
        bytes,
    }) = service.next_effect()
    else {
        return Err(Error::NotReady);
    };
    check(
        original == operation
            && Peer::decode(bytes, abi)?
                == Peer::Operation {
                    count: 0,
                    app: evaluate.app,
                    context: evaluate.context,
                },
    )?;
    let buffer = bytes.as_ptr();
    check(service.next_effect().is_none())?;
    check(service.leased_output(&operation, &transmission)?.as_ptr() == buffer)?;
    service.cancel(&operation)?;
    check(service.leased_output(&operation, &transmission)?.as_ptr() == buffer)?;
    check(
        matches!(service.next_effect(), Some(Effect::Close { operation: original })
        if original == operation),
    )?;
    service.retired(&operation)?;
    check(service.leased_output(&operation, &transmission) == Err(Error::Stale))?;
    check(service.next_result().is_none())
}

#[test]
fn reused_slots_reject_original_handles_and_keep_effect_order() -> Result<(), Error> {
    let limits = Limits {
        clients: 2,
        operations: 2,
        ..Limits::default()
    };
    let mut service = Service::new(limits, Abi::native())?;
    let old_client = service.connect()?;
    let client = service.connect()?;
    let mut foreign = Service::new(limits, Abi::native())?;
    let foreign_client = foreign.connect()?;
    foreign.create(&foreign_client)?;
    check(service.create(&foreign_client) == Err(Error::Stale))?;
    service.client_closed(&old_client)?;
    let new_client = service.connect()?;
    check(service.client_closed(&old_client) == Err(Error::Stale))?;
    service.create(&new_client)?;
    service.create(&client)?;
    let open = |service: &mut Service, client: &Client, request| {
        service.evaluate(
            client,
            Evaluate {
                request,
                peer: [5; 32],
                app: [4; 64],
                options: Options::default(),
                context: None,
            },
            1,
            100,
        )
    };
    let old = open(&mut service, &client, 1)?;
    let other = open(&mut service, &client, 2)?;
    let foreign_op = open(&mut foreign, &foreign_client, 1)?;
    check(service.cancel(&foreign_op) == Err(Error::Stale))?;
    service.cancel(&old)?;
    let replacement = open(&mut service, &client, 3)?;
    check(service.cancel(&old) == Err(Error::Stale))?;
    for expected in [replacement.clone(), other.clone()] {
        check(
            matches!(service.next_effect(), Some(Effect::Open { operation, .. }) if operation == expected),
        )?;
        service.connect_failed(&expected, Error::Io)?;
    }
    for expected in [replacement, other] {
        let result = service.next_result().ok_or(Error::NotReady)?;
        check(result.operation == expected && result.result.status == Status::Failure)?;
    }
    service.client_closed(&new_client)?;
    service.client_closed(&client)?;
    check(service.is_quiescent())
}

#[test]
fn conflicting_force_options_preserve_request_and_original_incoming_admission() -> Result<(), Error>
{
    let mut service = Service::new(Limits::default(), Abi::native())?;
    let (listener, client, operation, incoming) = incoming(&mut service)?;
    let options = Options {
        force_delta: 1,
        force_full: 1,
        ..Options::default()
    };
    let before = service.next_operation;
    check(
        request(
            &mut service,
            &client,
            Request::Evaluate(Evaluate {
                request: 23,
                peer: [5; 32],
                app: [4; 64],
                options,
                context: None,
            }),
        ) == Err(Error::InvalidInput),
    )?;
    for id in [incoming, incoming + 1] {
        check(
            request(
                &mut service,
                &client,
                Request::Accept {
                    incoming: id,
                    request: 23,
                    options,
                },
            ) == Err(Error::InvalidInput),
        )?;
    }
    check(service.next_operation == before && service.operations.len() == 1)?;
    let entry = service
        .operations
        .get(service.op_slot(&operation)?)
        .ok_or(Error::Stale)?;
    check(entry.client == listener && entry.request == 0 && entry.expires == 100)?;
    check(matches!(
        entry.state,
        State::Incoming {
            count: 17,
            notice: IncomingNotice::Taken,
            ..
        }
    ))?;
    check(service.next_effect().is_none())?;
    check(
        request(
            &mut service,
            &client,
            Request::Accept {
                incoming,
                request: 23,
                options: Options::default(),
            },
        )? == Some(operation.clone()),
    )?;
    service.cancel(&operation)?;
    check(
        matches!(service.next_effect(), Some(Effect::Close { operation: original }) if original == operation),
    )?;
    service.retired(&operation)?;
    check(service.next_result().is_none() && service.op_slot(&operation) == Err(Error::Stale))?;
    close_sources(&mut service, &listener, &client)?;

    // Actual empty-set wire exchange must obey the same local forced-delta
    // option, including the chooser's otherwise unconditional empty shortcut.
    let abi = Abi::native();
    let empty = Set::new(set::Limits::default(), abi)?;
    let options = Options {
        force_delta: 1,
        ..Options::default()
    };
    let mut left = Union::initiate(
        empty.snapshot(),
        options,
        union::Limits::default(),
        [4; 64],
        None,
    )?;
    let first = left.outbound().ok_or(Error::NotReady)?;
    let token = first.transmission;
    let Peer::Operation { count, .. } = Peer::decode(first.bytes, abi)? else {
        return Err(Error::Conflict);
    };
    check(count == 0)?;
    left.sent(&token)?;
    let mut right = Union::accept(empty.snapshot(), options, union::Limits::default(), count)?;
    let mut codec = Zlib::new();
    let mut saw_ibf = false;
    for _ in 0..256 {
        left.advance(&mut codec, 1)?;
        right.advance(&mut codec, 1)?;
        for left_first in [true, false] {
            let (source, target) = if left_first {
                (&mut left, &mut right)
            } else {
                (&mut right, &mut left)
            };
            if let Some(output) = source.outbound() {
                let token = output.transmission;
                let bytes = output.bytes.to_vec();
                let message = Peer::decode(&bytes, abi)?;
                check(!matches!(
                    message,
                    Peer::Full { .. } | Peer::FullElement(_) | Peer::FullDone
                ))?;
                saw_ibf |= matches!(message, Peer::Ibf { .. });
                source.sent(&token)?;
                target.receive(&bytes, &mut codec)?;
            }
        }
        if left.close_needed() || right.close_needed() {
            break;
        }
    }
    check(saw_ibf && (left.close_needed() || right.close_needed()))?;
    check(left.phase() != Phase::Failed && right.phase() != Phase::Failed)?;
    left.retired();
    right.retired();
    for union in [&mut left, &mut right] {
        let result = union.next_result().ok_or(Error::NotReady)?;
        check(
            result.status == Status::Done && result.current_size == 0 && result.element.is_none(),
        )?;
        check(union.next_result().is_none() && union.outbound().is_none())?;
    }
    Ok(())
}

#[test]
fn forced_peer_mode_conflicts_preserve_leased_strata_and_cancel_original_scope() -> Result<(), Error>
{
    let padding = [0; 16];
    let buckets = [0; 20];
    for incompatible in [
        Peer::Full {
            request: false,
            remote_difference: 9,
            remote_size: u32::MAX,
            local_difference: 11,
            padding: &padding,
        },
        Peer::Full {
            request: true,
            remote_difference: 9,
            remote_size: u32::MAX,
            local_difference: 11,
            padding: &padding,
        },
        Peer::Ibf {
            size: 37,
            offset: 0,
            salt_field: 0,
            counter_bits: 1,
            data: &buckets,
        },
    ] {
        let mut service = Service::new(
            Limits {
                union: union::Limits {
                    output_frames: 1,
                    ..union::Limits::default()
                },
                ..Limits::default()
            },
            Abi::native(),
        )?;
        let (listener, client, operation, incoming) = incoming(&mut service)?;
        let full = matches!(incompatible, Peer::Ibf { .. });
        let options = Options {
            force_full: u8::from(full),
            force_delta: u8::from(!full),
            ..Options::default()
        };
        let _operation = request(
            &mut service,
            &client,
            Request::Accept {
                incoming,
                request: 23,
                options,
            },
        )?;
        service.advance(&mut Zlib::new(), 8)?;
        let abi = service.abi;
        let (transmission, original) = match service.next_effect().ok_or(Error::NotReady)? {
            Effect::Send {
                operation: actual,
                transmission,
                bytes,
            } => {
                check(
                    actual == operation && matches!(Peer::decode(bytes, abi)?, Peer::Strata { .. }),
                )?;
                (transmission, bytes.to_vec())
            }
            _ => return Err(Error::Conflict),
        };
        let bytes = peer(incompatible, service.abi)?;
        check(service.receive(&operation, &bytes, &mut Zlib::new()) == Err(Error::Unsupported))?;
        let slot = service.op_slot(&operation)?;
        let entry = service.operations.get_mut(slot).ok_or(Error::Stale)?;
        check(entry.expires == 100 && entry.request == 23)?;
        let State::Running(union) = &mut entry.state else {
            return Err(Error::Conflict);
        };
        check(union.phase() == Phase::Failed && union.size() == 1 && union.rounds() == 0)?;
        let retained = union.outbound().ok_or(Error::NotReady)?;
        check(retained.transmission == transmission && retained.bytes == original)?;
        service.cancel(&operation)?;
        check(service.next_result().is_none())?;
        check(
            matches!(service.next_effect(), Some(Effect::Close { operation: original }) if original == operation),
        )?;
        service.sent(&operation, &transmission)?;
        service.retired(&operation)?;
        check(service.next_result().is_none() && service.op_slot(&operation) == Err(Error::Stale))?;
        close_sources(&mut service, &listener, &client)?;
    }
    Ok(())
}

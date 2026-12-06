use super::{
    Data, Instance, Limits, Outcome, OwnedClient, OwnedSlot, PutBuffer, Request, RequestBuffer,
    ReservationSlot, Response, Status,
};
use gnunet_types::{Duration, Error, MonoInstant};
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer, MessageHeader, MessageType,
    datastore::{DATA_LEN, DataHeader, STATUS_LEN},
};

#[test]
fn owned_receive_ignores_unknown_frames_and_commits_only_retained_replies() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut slots = [OwnedSlot::new()];
    let mut client = OwnedClient::new(
        &mut instance,
        &mut slots,
        &mut [],
        Limits {
            max_pending: 1,
            ..Limits::default()
        },
    )?;
    let epoch = client.begin_connection(MonoInstant(0))?;
    let operation = client.submit(Request::Replication, None, MonoInstant(1), Duration(100))?;
    let sent = client
        .next_send_owned(epoch, MonoInstant(2), |_| Ok(()))?
        .ok_or(Error::NotReady)?;
    client.written(sent.token)?;

    let mut unknown = FrameBuffer::zeroed(8, 0)?;
    MessageHeader::from_total_size(MessageType::new(0xfffe), unknown.len())?
        .encode(unknown.bytes_mut())?;
    assert!(
        client
            .receive_owned(epoch, unknown.input(), MonoInstant(3), 0)?
            .is_none()
    );
    assert_eq!(unknown.len(), 8);

    let mut end = FrameBuffer::zeroed(4, 0)?;
    Response::End.encode(end.bytes_mut())?;
    let original = end.bytes().as_ptr();
    let capacity = end.retained_bytes();
    assert!(matches!(
        client.receive_owned(epoch, end.input(), MonoInstant(4), 0),
        Err(Error::Capacity)
    ));
    assert_eq!(end.bytes().as_ptr(), original);
    assert_eq!(client.take(operation), Err(Error::NotReady));

    let (completion, frame) = client
        .receive_owned(epoch, end.input(), MonoInstant(5), capacity)?
        .ok_or(Error::NotReady)?;
    assert_eq!(completion.operation, operation);
    assert_eq!(completion.outcome, Outcome::NotFound);
    assert_eq!(frame.bytes().as_ptr(), original);
    assert_eq!(Response::decode(frame.bytes())?, Response::End);
    assert!(end.is_empty());
    assert_eq!(client.take(operation)?, completion);
    Ok(())
}

#[test]
fn owned_request_survives_queue_refusal_and_moves_its_original_buffer() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut slots = [OwnedSlot::new()];
    let mut client = OwnedClient::new(
        &mut instance,
        &mut slots,
        &mut [],
        Limits {
            max_pending: 1,
            ..Limits::default()
        },
    )?;
    let epoch = client.begin_connection(MonoInstant(0))?;
    let request = Request::Get {
        key: Some(&[5; 64]),
        kind: 9,
        next_uid: 0,
        random: false,
    };
    let operation = client.submit(request, None, MonoInstant(1), Duration(100))?;
    let original = client.slots[0].buffer.bytes().as_ptr();

    assert!(matches!(
        client.next_send_owned(epoch, MonoInstant(2), |_| Err(Error::Capacity)),
        Err(Error::Capacity)
    ));
    let send = client
        .next_send_owned(epoch, MonoInstant(3), |_| Ok(()))?
        .ok_or(Error::NotReady)?;
    assert_eq!(send.frame.bytes().as_ptr(), original);
    assert_eq!(send.deadline, MonoInstant(101));
    assert_eq!(send.token.operation(), operation);
    assert_eq!(Request::decode(send.frame.bytes())?, request);

    drop(send.frame);
    client.written(send.token)?;
    let mut bytes = [0; DATA_LEN];
    let len = Response::Data(Data {
        reservation: 0,
        kind: 9,
        priority: 0,
        anonymity: 0,
        replication: 0,
        uid: 1,
        expiration: AbsoluteTime::from_micros(100),
        key: &[6; 64],
        value: &[],
    })
    .encode(&mut bytes)?;
    assert_eq!(
        client.receive(epoch, &bytes[..len], MonoInstant(4)),
        Err(Error::Malformed)
    );
    assert!(client.needs_retire());
    client.retire(epoch, MonoInstant(4))?;
    assert_eq!(client.take(operation)?.outcome, Outcome::Interrupted);
    Ok(())
}

#[test]
fn put_admits_a_produced_value_without_moving_its_bytes() -> Result<(), Error> {
    const BODY: &[u8] = b"actual block bytes";
    let limit = DATA_LEN + BODY.len();
    let timeout = Duration(100);
    let mut instance = Instance::new();
    let mut slots = [OwnedSlot::new()];
    let mut reservations = [ReservationSlot::default()];
    let mut client = OwnedClient::new(
        &mut instance,
        &mut slots,
        &mut reservations,
        Limits {
            max_frame_bytes: limit,
            max_pending: 1,
            ..Limits::default()
        },
    )?;
    let epoch = client.begin_connection(MonoInstant(0))?;
    let reserve = client.submit(
        Request::Reserve {
            amount: BODY.len() as u64,
            entries: 1,
        },
        None,
        MonoInstant(1),
        timeout,
    )?;
    let sent = client
        .next_send_owned(epoch, MonoInstant(2), |_| Ok(()))?
        .ok_or(Error::NotReady)?;
    client.written(sent.token)?;
    let mut status = [0; STATUS_LEN];
    Status {
        code: 23,
        min_expiration: AbsoluteTime::from_micros(0),
        message: None,
    }
    .encode(&mut status)?;
    client.receive(epoch, &status, MonoInstant(3))?;
    let authorization = client.take(reserve)?.reservation.ok_or(Error::NotReady)?;
    let header = DataHeader {
        reservation: authorization.value(),
        kind: 2,
        priority: 7,
        anonymity: 1,
        replication: 3,
        uid: 99,
        expiration: AbsoluteTime::from_micros(90),
        key: &[4; 64],
    };

    assert!(matches!(
        PutBuffer::new(BODY.len() + 1, limit),
        Err(Error::TooLarge)
    ));
    assert_eq!(
        client.submit_put(
            PutBuffer::new(BODY.len(), limit)?,
            header,
            None,
            MonoInstant(4),
            timeout
        ),
        Err(Error::PermissionDenied)
    );
    assert_eq!(client.pending(), 0);

    let mut buffer = PutBuffer::new(BODY.len(), limit)?;
    buffer.value_mut().copy_from_slice(BODY);
    let original = buffer.value_mut().as_ptr();
    let put = buffer.prepare(header)?;
    let mut canonical = [0; DATA_LEN + BODY.len()];
    Request::Put(header.with_value(BODY)).encode(&mut canonical)?;
    assert_eq!(put.bytes(), canonical);
    let operation =
        client.submit_prepared_put(put, Some(authorization), MonoInstant(5), timeout)?;
    assert!(matches!(
        client.next_send_owned(epoch, MonoInstant(6), |_| Err(Error::Capacity)),
        Err(Error::Capacity)
    ));
    let sent = client
        .next_send_owned(epoch, MonoInstant(7), |_| Ok(()))?
        .ok_or(Error::NotReady)?;
    assert_eq!(sent.token.operation(), operation);
    assert_eq!(sent.frame.bytes()[DATA_LEN..].as_ptr(), original);
    assert_eq!(sent.frame.bytes(), canonical);
    assert!(matches!(
        Request::decode(sent.frame.bytes())?,
        Request::Put(Data { uid: 0, .. })
    ));
    Ok(())
}

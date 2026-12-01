use super::{
    Data, Instance, Limits, Outcome, OwnedClient, OwnedSlot, Request, RequestBuffer, Response,
};
use gnunet_types::{Duration, Error, MonoInstant};
use gnunet_wire::official::{AbsoluteTime, datastore::DATA_LEN};

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The assertions verify buffer identity and original-epoch reply checks"
)]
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

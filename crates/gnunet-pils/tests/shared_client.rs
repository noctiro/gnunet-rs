//! Ownership at the shared PILS transmit boundary.
#![cfg(feature = "shared-frame")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "The tests assert independent request and transmit facts after fallible setup"
)]

use gnunet_hello::HelloBuilder;
use gnunet_pils::{
    HelloLimits, Profile,
    client::{Epoch, FeedDisposition, Instance, KeyTarget, LostFeed, Outbound, SharedClient},
};
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, SharedFrame, SignaturePurpose, pils::Request};

const LIMITS: HelloLimits = HelloLimits {
    maximum_input_bytes: 1024,
    maximum_address_bytes: 256,
    maximum_addresses: 8,
};

fn admit<'owner, const O: usize>(
    client: &mut SharedClient<'owner, O>,
    epoch: Epoch<'owner>,
) -> Result<(Outbound<'owner>, SharedFrame), Error> {
    let mut frame = None;
    let transmit = client
        .admit_next_shared(epoch, |_, accepted| {
            frame = Some(accepted);
            Ok(())
        })?
        .ok_or(Error::NotReady)?;
    Ok((transmit, frame.ok_or(Error::NotReady)?))
}

#[test]
fn refused_feed_keeps_its_queue_position_and_is_reported_unsubmitted() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut client = SharedClient::<2>::new(&mut instance, Profile::Reference029, LIMITS)?;
    let now = AbsoluteTime::from_micros(0);
    let epoch = client.begin_connection(now)?;
    let mut addresses = [0; 64];
    let mut builder = HelloBuilder::new(&mut addresses, LIMITS);
    builder.add_address(b"tcp://127.0.0.1:2086")?;
    let feed = client.feed_addresses(epoch, builder.address_set(), now)?;
    let next = client.next_request_len(epoch)?;
    assert_eq!(
        client.admit_next_shared(epoch, |id, frame| {
            assert_eq!(id, feed);
            assert!(matches!(
                Request::decode(frame.bytes())?,
                Request::Feed { .. }
            ));
            Err(Error::WouldBlock)
        }),
        Err(Error::WouldBlock)
    );
    assert_eq!(client.next_request_len(epoch)?, next);

    let loss = client.connection_lost(epoch, now)?;
    let mut feeds = loss.feeds();
    assert_eq!(
        feeds.next(),
        Some(LostFeed {
            operation: feed,
            disposition: FeedDisposition::NotSubmitted,
        })
    );
    assert_eq!(feeds.next(), None);
    let reconnected = client.begin_connection(now)?;
    assert_eq!(client.next_request_len(reconnected)?, None);
    Ok(())
}

#[test]
fn reconnect_reuses_the_sign_allocation_and_request_id_with_a_new_lease() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut client = SharedClient::<1>::new(&mut instance, Profile::Reference029, LIMITS)?;
    let mut region = [0x41; 24];
    SignaturePurpose::new(35, region.len() - 8)?.encode(&mut region)?;
    let operation = client.sign(&region, KeyTarget::ServiceCurrent)?;
    let now = AbsoluteTime::from_micros(0);
    let old_epoch = client.begin_connection(now)?;
    let (first, original) = admit(&mut client, old_epoch)?;
    let request = Request::decode(original.bytes())?;
    assert!(matches!(request, Request::Sign { region: signed, .. } if signed == region));
    assert_eq!(client.connection_lost(old_epoch, now)?.retained(), 1);

    let epoch = client.begin_connection(now)?;
    let (retry, replay) = admit(&mut client, epoch)?;
    // Keep the original reference alive to distinguish sharing from allocator reuse.
    assert!(core::ptr::eq(original.bytes(), replay.bytes()));
    assert_eq!(Request::decode(replay.bytes())?, request);
    assert_eq!(retry.operation, operation);
    assert_ne!(retry.transmit, first.transmit);
    assert_eq!(client.written(epoch, first.transmit), Err(Error::Stale));
    assert_eq!(client.written(epoch, retry.transmit)?.operation, operation);
    Ok(())
}

#[test]
fn canceled_request_keeps_the_original_writer_bytes_valid_until_drain() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut client = SharedClient::<1>::new(&mut instance, Profile::Reference029, LIMITS)?;
    let epoch = client.begin_connection(AbsoluteTime::from_micros(0))?;
    let operation = client.ecdh([7; 32], KeyTarget::ServiceCurrent)?;
    let (tx, writer) = admit(&mut client, epoch)?;

    client.cancel(operation)?;
    assert!(!client.operation_quiescent(operation)?);
    let replacement = client.ecdh([8; 32], KeyTarget::ServiceCurrent)?;
    assert_eq!(client.next_request_len(epoch)?, None);
    let old_request = Request::decode(writer.bytes())?;
    assert!(matches!(old_request, Request::Ecdh { public, .. } if public == [7; 32]));
    drop(writer);

    let written = client.written(epoch, tx.transmit)?;
    assert_eq!(written.operation, operation);
    assert!(written.canceled);
    assert!(client.operation_quiescent(operation)?);
    let (next, frame) = admit(&mut client, epoch)?;
    assert_eq!(next.operation, replacement);
    let request = Request::decode(frame.bytes())?;
    assert!(matches!(request, Request::Ecdh { public, .. } if public == [8; 32]));
    Ok(())
}

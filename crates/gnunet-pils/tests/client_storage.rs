//! Optional native storage and phased MQ retirement without changing wire/owner rules.
#![cfg(feature = "alloc")]
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_hello::{BLOCK_HEADER_LEN, HelloBuilder, Scratch, Workspace};
use gnunet_pils::{
    HelloLimits, Profile,
    client::{HeapClient, Inbound, Instance, LocalKeyStatus},
};
#[cfg(feature = "service")]
use gnunet_pils::{
    MasterKey, Service,
    client::{ByteStorage, Client, HeapBytes, KeyTarget},
};
use gnunet_types::Error;
#[cfg(feature = "service")]
use gnunet_wire::official::SignaturePurpose;
use gnunet_wire::official::{
    AbsoluteTime,
    pils::{PEER_UPDATE_PREFIX, PeerUpdate},
};
fn limits() -> HelloLimits {
    HelloLimits {
        maximum_input_bytes: 65535,
        maximum_address_bytes: 4096,
        maximum_addresses: 64,
    }
}
#[test]
fn canonical_announcements_need_no_scratch_and_unordered_ones_keep_the_original_wire()
-> Result<(), Error> {
    let profile = Profile::ReferenceDeterministic;
    let mut instance = Instance::new();
    let mut client = HeapClient::<1>::new(&mut instance, profile, limits())?;
    let now = AbsoluteTime::from_micros(100);
    let epoch = client.begin_connection(now)?;

    let mut addresses = [0; 64];
    let mut builder = HelloBuilder::new(&mut addresses, limits());
    let first = b"z://first";
    builder.add_address(first)?;
    builder.add_address(b"a://second")?;
    let key = EddsaPrivateKey::from_seed([19; 32]);
    let hello = builder.sign(&key, AbsoluteTime::NEVER, profile.hello())?;
    let address_bytes = hello.address_bytes().len();
    let hash = hello.address_hash(profile.hello());
    let mut block = vec![0; hello.block_len()?];
    hello.encode_block(&mut block)?;
    let mut reordered = block.clone();
    reordered[BLOCK_HEADER_LEN..].rotate_left(first.len() + 1);

    let mut workspace = Workspace::default();
    let mut frame = vec![0; PEER_UPDATE_PREFIX + block.len()];
    for (wire_block, normalize) in [(block.as_slice(), false), (&reordered, true)] {
        PeerUpdate {
            hash,
            block: wire_block,
        }
        .encode(&mut frame)?;
        let Inbound::Identity {
            identity,
            local_key,
            ..
        } = client.receive_with_scratch(
            epoch,
            &mut frame,
            Scratch::Growable(&mut workspace),
            now,
        )?
        else {
            return Err(Error::NotReady);
        };
        let announcement = client.announcement().ok_or(Error::NotReady)?;
        assert_eq!(local_key, LocalKeyStatus::Disabled);
        assert_eq!(identity.peer(), key.public_key());
        assert_eq!(identity.address_hash(), hash);
        assert_eq!(announcement.block(), wire_block);
        if normalize {
            assert!(
                (address_bytes..=limits().maximum_address_bytes)
                    .contains(&workspace.retained_bytes())
            );
        } else {
            assert_eq!(workspace.retained_bytes(), 0);
        }
        assert!(frame.iter().all(|byte| *byte == 0));
    }
    Ok(())
}
#[cfg(feature = "service")]
#[test]
fn exact_native_backing_handles_full_wire_request_without_embedding_payload_arrays()
-> Result<(), Error> {
    assert!(
        core::mem::size_of::<HeapClient<'_, 32>>()
            < core::mem::size_of::<Client<'_, 32, 65535, 65535>>()
    );
    assert!(HeapBytes::zeroed(usize::MAX).is_err());
    let mut instance = Instance::new();
    let mut client = HeapClient::<4>::new(&mut instance, Profile::Reference029, limits())?;
    let mut region = vec![0x41; 65527];
    SignaturePurpose::new(35, 65519)?.encode(&mut region)?;
    let id = client.sign(&region, KeyTarget::ServiceCurrent)?;
    let epoch = client.begin_connection(AbsoluteTime::from_micros(0))?;
    assert_eq!(client.next_request_len(epoch)?, Some(65535));
    let mut frame = vec![0; 65535];
    let tx = client
        .next_request(epoch, &mut frame)?
        .ok_or(Error::NotReady)?;
    assert_eq!(tx.operation, id);
    assert_eq!(tx.len, 65535);
    assert_eq!(&frame[..2], &u16::MAX.to_be_bytes());
    assert_eq!(&frame[8..], region.as_slice());
    assert_eq!(client.next_request_len(epoch)?, None);
    client.written(epoch, tx.transmit)?;
    let mut service = Service::<4096>::new(
        MasterKey::from_seed([17; 32]),
        Profile::Reference029,
        100,
        limits(),
    )?;
    let mut reply = [0; 104];
    service.receive(&frame, &mut [], 100, &mut reply)?;
    match client.receive(epoch, &mut reply, &mut [], AbsoluteTime::from_micros(100))? {
        Inbound::Complete(gnunet_pils::client::Completion::Signature {
            peer, signature, ..
        }) => peer.verify(35, &region, &signature)?,
        _ => return Err(Error::Malformed),
    }
    assert_eq!(reply, [0; 104]);
    assert_eq!(client.pending(), 0);
    Ok(())
}
#[cfg(all(feature = "service", feature = "local-key"))]
#[test]
fn phased_loss_revokes_old_authority_before_retry_clock_registration() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut client = HeapClient::<4>::new(&mut instance, Profile::Reference029, limits())?;
    client.enable_local_key(MasterKey::from_seed([17; 32]))?;
    let service = Service::<4096>::new(
        MasterKey::from_seed([17; 32]),
        Profile::Reference029,
        100,
        limits(),
    )?;
    let epoch = client.begin_connection(AbsoluteTime::from_micros(0))?;
    let mut announcement = service.announcement().to_vec();
    client.receive(
        epoch,
        &mut announcement,
        &mut [0; 4096],
        AbsoluteTime::from_micros(100),
    )?;
    let old = client.identity().ok_or(Error::NotReady)?;
    let operation = client.ecdh([7; 32], KeyTarget::Exact(old))?;
    let mut frame = [0; 40];
    let tx = client
        .next_request(epoch, &mut frame)?
        .ok_or(Error::NotReady)?;
    let report = client.prepare_connection_lost(epoch)?;
    assert_eq!(report.retained(), 1);
    assert!(client.identity().is_none() && client.local_key().is_none());
    assert_eq!(client.local_key_status(), LocalKeyStatus::Waiting);
    assert!(client.retry_registration_pending());
    assert_eq!(client.next_wakeup(), None);
    assert!(!client.connection_needed(AbsoluteTime::from_micros(u64::MAX)));
    assert_eq!(
        client.begin_connection(AbsoluteTime::from_micros(u64::MAX)),
        Err(Error::NotReady)
    );
    assert_eq!(
        client.ecdh([7; 32], KeyTarget::Exact(old)),
        Err(Error::Stale)
    );
    client.register_retry(AbsoluteTime::from_micros(100))?;
    assert!(!client.retry_registration_pending());
    assert!(client.connection_needed(AbsoluteTime::from_micros(0)));
    let new = client.begin_connection(AbsoluteTime::from_micros(0))?;
    let mut replay = [0; 40];
    let retried = client
        .next_request(new, &mut replay)?
        .ok_or(Error::NotReady)?;
    assert_eq!(retried.operation, operation);
    assert_eq!(frame, replay);
    assert_ne!(retried.transmit, tx.transmit);
    assert_eq!(client.written(new, tx.transmit), Err(Error::Stale));
    Ok(())
}

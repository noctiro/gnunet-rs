use super::*;
use gnunet_eddsa::{EddsaPrivateKey, EddsaSignature};
use gnunet_hello::{HelloBuilder, SignatureProfile};
use gnunet_service_runtime::clock::SystemClock;

#[test]
fn url_offer_queues_bounded_dials_without_publishing_a_hello() -> Result<(), Error> {
    let url = include_bytes!("../../../../crates/gnunet-hello/tests/fixtures/normal.url");
    let limits = Limits {
        addresses: 3,
        try_connect: false,
        ..Limits::default()
    };
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut monitor = ps::Instance::new();
    let mut writer = ps::Instance::new();
    let mut discovery = Discovery::new(&mut monitor, &mut writer, None, clock, limits)?;

    discovery.offer_url(url, 0)?;
    discovery.offer_url(url, 0)?;
    assert!(discovery.records.is_empty());
    assert_eq!(discovery.hints.len(), 3);
    let original = discovery.hints.front().ok_or(Fault::NotReady)?;
    let peer = EddsaPublicKey::from_bytes(original.peer);
    let original_uri = original.uri.clone();

    let mut scratch = [0; 64];
    let mut builder = HelloBuilder::new(&mut scratch, limits.hello);
    builder.add_address(b"tcp://127.0.0.1:2086")?;
    let invalid = builder.with_signature(
        peer,
        EddsaSignature::from_bytes([0; 64]),
        AbsoluteTime::NEVER,
    );
    let mut text = buffer(invalid.url_len()?)?;
    invalid.write_url(&mut text)?;
    assert!(matches!(
        discovery.offer_url(&text, 0),
        Err(Error(cause)) if matches!(*cause, crate::Cause::Protocol(Fault::Authentication))
    ));

    let other = builder.sign(
        &EddsaPrivateKey::from_seed([14; 32]),
        AbsoluteTime::NEVER,
        limits.pils_profile.hello(),
    )?;
    other.write_url(&mut text)?;
    assert!(matches!(
        discovery.offer_url(&text, 0),
        Err(Error(cause)) if matches!(*cause, crate::Cause::Protocol(Fault::Capacity))
    ));

    assert_eq!(discovery.hints.len(), 3);
    let retained = discovery.hints.pop_front().ok_or(Fault::NotReady)?;
    assert_eq!(retained.uri, original_uri);
    assert_eq!(retained.peer, *peer.as_bytes());
    // Another explicit command may retry an address whose previous hint was consumed.
    discovery.offer_url(url, 0)?;
    assert_eq!(
        discovery.hints.back().ok_or(Fault::NotReady)?.uri,
        original_uri
    );
    assert_eq!(discovery.hints.len(), 3);
    assert!(discovery.records.is_empty());
    Ok(())
}

#[test]
fn cache_and_dial_share_the_original_admitted_hello() -> Result<(), Error> {
    let mut scratch = [0; 128];
    let mut builder = HelloBuilder::new(
        &mut scratch,
        gnunet_hello::Limits {
            maximum_input_bytes: 512,
            maximum_address_bytes: 128,
            maximum_addresses: 2,
        },
    );
    let tcp = b"tcp://127.0.0.1:2086";
    let udp = b"udp://127.0.0.1:2086";
    builder.add_address(tcp)?;
    builder.add_address(udp)?;
    let profile = SignatureProfile::DeterministicPidDerivation;
    let key = EddsaPrivateKey::from_seed([13; 32]);
    let hello = builder.sign(&key, AbsoluteTime::NEVER, profile)?;
    let verified = hello.verify_at(profile, AbsoluteTime::UNIX_EPOCH)?;
    let mut record = Record::new(verified, true)?;
    let mut expected = buffer(hello.block_len()?)?;
    hello.encode_block(&mut expected)?;
    assert_eq!(record.block(), expected);
    assert_eq!(record.message.len(), expected.len() + 8);
    assert!(record.cache_pending && record.store_pending);

    for accepted in [false, false, true] {
        assert_eq!(
            record.try_address(|peer, uri| {
                assert_eq!(peer, *key.public_key().as_bytes());
                assert_eq!(uri, udp);
                Ok(accepted)
            })?,
            accepted
        );
    }
    assert!(record.try_address(|_, uri| {
        assert_eq!(uri, tcp);
        Ok(true)
    })?);
    assert!(!record.try_address(|_, _| Err(Fault::Stale.into()))?);
    Ok(())
}

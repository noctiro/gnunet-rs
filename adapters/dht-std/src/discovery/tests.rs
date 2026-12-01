use super::*;
use gnunet_crypto::{EddsaPrivateKey, EddsaSignature};
use gnunet_hello::{HelloBuilder, SignatureProfile};
use gnunet_service_runtime::clock::SystemClock;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert exact admitted bytes and unchanged cache after refusals"
)]
fn url_offer_retains_the_canonical_frame_only_after_admission() -> Result<(), Error> {
    let url = include_bytes!("../../../../crates/gnunet-hello/tests/fixtures/normal.url");
    let message = include_bytes!("../../../../crates/gnunet-hello/tests/fixtures/normal.message");
    let limits = Limits {
        addresses: 2,
        address_bytes: message.len(),
        ..Limits::default()
    };
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let source = EndpointSource::unix_with_clock("unused-peerstore".into(), Arc::clone(&clock));
    let mut monitor = ps::Instance::new();
    let mut writer = ps::Instance::new();
    let mut discovery = Discovery::new(&mut monitor, &mut writer, source, clock, limits, false)?;

    assert!(discovery.offer_url(url, 0)?);
    assert!(!discovery.offer_url(url, 0)?);
    let original = &discovery.records[0];
    assert_eq!(&original.message, message);
    let peer = EddsaPublicKey::from_bytes(original.peer);
    let original_bytes = original.message.as_ptr();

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

    assert_eq!(discovery.records.len(), 1);
    let retained = &discovery.records[0];
    assert_eq!(retained.message.as_ptr(), original_bytes);
    assert_eq!(&retained.message, message);
    assert!(retained.cache_pending);
    assert!(!retained.store_pending);
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the cache view and candidate cursor over one verified message"
)]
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

//! Startup semantics for qualified but invalid IDENTITY stores.

use super::{Failure, Temporary};
use gnunet_identity::Limits;
use gnunet_identity_host::{Error, backend, database};
use gnunet_types::Error as Fault;
use zeroize::Zeroizing;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the distinct recovery failures while propagating fixture creation errors"
)]
fn refuses_missing_and_malformed_images_in_existing_stores() -> Result<(), Failure> {
    let temporary = Temporary::new()?;
    let storage = backend::Limits { body_bytes: 1024 };
    let limits = Limits::default();
    let missing = temporary.0.join("missing");
    let (store, _) = backend::Store::open(backend::Namespace::Identity, &missing, storage)?;
    drop(store);
    assert!(matches!(
        database::recover(&missing, storage, limits),
        Err(Error::Protocol(Fault::OutcomeUnknown))
    ));

    let images: &[(&str, &[u8])] = &[
        ("empty", b""),
        ("short-row", b"GIDCORE1\0\0\0\x01\0\0"),
        ("trailing", b"GIDCORE1\0\0\0\0\0"),
    ];
    for (name, bytes) in images {
        let path = temporary.0.join(name);
        let (mut store, _) = backend::Store::open(backend::Namespace::Identity, &path, storage)?;
        store.commit(0, Zeroizing::new(bytes.to_vec()))?;
        drop(store);
        assert!(matches!(
            database::recover(&path, storage, limits),
            Err(Error::Protocol(Fault::Storage))
        ));
    }
    Ok(())
}

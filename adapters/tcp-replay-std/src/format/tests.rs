//! Store and reopen a catalog containing inserts and replacements.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Check the actual reopened image against fixed V2 record bytes"
)]
use super::*;
use crate::NAMESPACE;
use gnunet_native::{entropy, filesystem::Directory};
use gnunet_snapshot_host::backend::{Limits, Store};
use std::{ffi::OsStr, fs, io, path::PathBuf};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> io::Result<Self> {
        let mut nonce = [0; 16];
        entropy::fill(&mut nonce)?;
        let parent = std::env::temp_dir();
        let name = format!(
            "gnunet-tcp-replay-image-{:032x}",
            u128::from_be_bytes(nonce)
        );
        Directory::open(&parent)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _removed = fs::remove_dir_all(&self.0);
    }
}

fn commit(image: &mut Image, store: &mut Store, change: Change) -> TestResult {
    let (body, update) = image.prepare(change)?;
    // The worker's body must hold the original bytes unchanged until completion.
    assert!(matches!(image.prepare(change), Err(Error::Conflict)));
    let _receipt = store.commit(store.generation(), body)?;
    assert!(matches!(image.prepare(change), Err(Error::Conflict)));
    let _change = image.install(update)?;
    Ok(())
}

#[test]
fn streamed_replacements_preserve_v2_rows_and_catalog_limit_on_reopen() -> TestResult {
    let scratch = Scratch::new()?;
    let path = scratch.0.join("catalog");
    let local = EddsaPublicKey::from_bytes([3; 32]);
    let id = LedgerId([4; 32]);
    let max = maximum(3)?;
    let limits = Limits { body_bytes: max };
    let (mut store, _) = Store::open(NAMESPACE, &path, limits)?;
    let mut image = Image::empty(id, local, max)?;
    commit(&mut image, &mut store, Change::Initialize)?;
    commit(&mut image, &mut store, Change::Bind)?;
    let first = EddsaPublicKey::from_bytes([1; 32]);
    let last = EddsaPublicKey::from_bytes([2; 32]);
    use ReplayKind::{Acknowledgement, Handshake, Rekey};
    for (peer, kind, stamp) in [
        (last, Rekey, 81),
        (first, Handshake, 31),
        (last, Acknowledgement, 61),
        (last, Acknowledgement, 62),
    ] {
        let record = Record { peer, kind, stamp };
        let advance = image.advance(record)?.ok_or(Error::Stale)?;
        commit(&mut image, &mut store, Change::Store(advance))?;
    }
    let refused = Record {
        peer: last,
        kind: Handshake,
        stamp: 99,
    };
    assert!(matches!(image.advance(refused), Err(Error::Capacity)));

    drop(store);
    let (_store, opened) = Store::open(NAMESPACE, path, limits)?;
    let generation = opened.generation();
    assert_eq!(generation, 6);
    let bytes = opened.into_body();
    assert_eq!(&bytes[..8], b"GNTCPL02");
    assert_eq!(&bytes[72..80], &[0, 0, 0, 3, 1, 0, 0, 0]);
    let (reopened_id, reopened, bound) = Image::load(bytes, generation, local, max)?;
    assert_eq!(reopened_id, id);
    assert!(bound);
    assert_eq!(reopened.floor(first, Handshake), Some(31));
    assert_eq!(reopened.floor(last, Acknowledgement), Some(62));
    assert_eq!(reopened.floor(last, Rekey), Some(81));
    assert_eq!(reopened.floor(last, Handshake), None);
    let equal = Record {
        peer: last,
        kind: Acknowledgement,
        stamp: 62,
    };
    assert!(reopened.advance(equal)?.is_none());
    assert!(matches!(
        reopened.advance(Record { stamp: 61, ..equal }),
        Err(Error::Stale)
    ));
    Ok(())
}

use super::*;
use std::{fs, path::PathBuf};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn shared_fence_refuses_another_range_and_cached_address_stamps() -> Result<(), Error> {
    let mut nonce = [0; 16];
    gnunet_native::entropy::fill(&mut nonce).map_err(|_| Error::Entropy)?;
    let path = std::env::temp_dir().join(format!(
        "gnunet-sender-time-{:032x}",
        u128::from_be_bytes(nonce)
    ));
    fs::create_dir(&path).map_err(|_| Error::Storage)?;
    let scratch = Scratch(path);
    let path = scratch.0.join("journal");
    let mut journal = Journal::open(&path)?;
    let mut addresses = AddressStamps::default();
    let first = addresses.next(&mut journal, 100)?;
    let address_upper = journal.highwater();
    let (mut pending, _, _) = journal.prepare_monotime(0, 1)?;
    assert!(matches!(
        reserve(&mut journal, (), 100, NonZeroU64::MIN),
        Err(Error::WouldBlock)
    ));
    assert_eq!(addresses.next(&mut journal, 100), Err(Error::WouldBlock));
    assert_eq!(journal.highwater(), address_upper);
    let _aborted = journal.abort_prepared(&mut pending)?;
    drop(pending);

    let burned = {
        let abandoned = reserve(&mut journal, (), 100, NonZeroU64::MIN)?;
        abandoned.span.first()
    };
    assert_eq!(burned, address_upper + 1);
    assert_eq!(addresses.next(&mut journal, 100)?, first + 1);
    assert_eq!(journal.commits(), 2);
    drop(journal);

    let mut reopened = Journal::open(&path)?;
    assert_eq!(reopened.highwater(), burned);
    let next = reserve(&mut reopened, (), 100, NonZeroU64::MIN)?;
    assert_eq!(next.span.first(), burned + 1);
    Ok(())
}

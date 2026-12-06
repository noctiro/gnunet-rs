//! Mutation receipts for the in-memory backend.
use crate::dispatch::{self, Mutation};
use crate::test_support::{EDKEY, PKEY, PQUERY};
use gnunet_namecache::{Cache, Change, Limits};
use gnunet_types::Error;
use gnunet_wire::official::namecache::{NO, OK, Response, SYSERR};

#[test]
fn receipt_reports_the_actual_mutation_or_refusal() -> Result<(), Error> {
    let mut cache = Cache::new(Limits {
        entries: 1,
        bytes: 1024,
        block_bytes: 512,
    })?;
    let create = |cache: &mut Cache| {
        dispatch::mutate(cache, 0xfedcba98, Mutation::Cache(PKEY.into()), |_| {})
    };
    let (reply, change) = create(&mut cache)?;
    assert_eq!(change, Some(Change::Upsert(*PQUERY)));
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Cache {
            rid: 0xfedcba98,
            result: OK
        }
    ));
    assert_eq!(cache.stats().entries, 1);
    assert_eq!(create(&mut cache)?.1, None);

    let (reply, change) = dispatch::mutate(&mut cache, 8, Mutation::Cache(EDKEY.into()), |_| {})?;
    assert_eq!(change, None);
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Cache {
            rid: 8,
            result: SYSERR
        }
    ));
    assert_eq!(cache.stats().entries, 1);

    let delete = |cache: &mut Cache| dispatch::mutate(cache, 9, Mutation::Delete(PQUERY), |_| {});
    let (reply, change) = delete(&mut cache)?;
    assert_eq!(change, Some(Change::Delete(*PQUERY)));
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Delete { rid: 9, result: OK }
    ));
    let (reply, change) = delete(&mut cache)?;
    assert_eq!(change, None);
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Delete { rid: 9, result: NO }
    ));
    Ok(())
}

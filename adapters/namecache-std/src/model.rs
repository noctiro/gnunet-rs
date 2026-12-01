//! Mutation receipts for the in-memory backend.
use crate::dispatch;
use crate::test_support::{EDKEY, PKEY, PQUERY};
use gnunet_namecache::{Cache, Change, Limits};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{NO, OK, Request, Response, SYSERR},
};

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert wire results and matching memory changes"
)]
fn receipt_reports_the_actual_mutation_or_refusal() -> Result<(), Error> {
    let mut cache = Cache::new(Limits {
        entries: 1,
        bytes: 1024,
        block_bytes: 512,
    })?;
    let create = Request::Cache {
        rid: 0xfedcba98,
        expiration: AbsoluteTime::NEVER,
        block: PKEY,
    };
    let (reply, change) = dispatch::mutate(&mut cache, create, |_| {})?;
    assert_eq!(change, Some(Change::Upsert(*PQUERY)));
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Cache {
            rid: 0xfedcba98,
            result: OK
        }
    ));
    assert_eq!(cache.stats().entries, 1);
    assert_eq!(dispatch::mutate(&mut cache, create, |_| {})?.1, None);

    let (reply, change) = dispatch::mutate(
        &mut cache,
        Request::Cache {
            rid: 8,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: EDKEY,
        },
        |_| {},
    )?;
    assert_eq!((reply.result, change), (SYSERR, None));
    assert_eq!(cache.stats().entries, 1);

    let delete = Request::Delete {
        rid: 9,
        query: PQUERY,
    };
    let (reply, change) = dispatch::mutate(&mut cache, delete, |_| {})?;
    assert_eq!(change, Some(Change::Delete(*PQUERY)));
    assert!(matches!(
        Response::decode(reply.frame.bytes())?,
        Response::Delete { rid: 9, result: OK }
    ));
    let (reply, change) = dispatch::mutate(&mut cache, delete, |_| {})?;
    assert_eq!((reply.result, change), (NO, None));
    Ok(())
}

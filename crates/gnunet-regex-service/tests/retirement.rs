//! Outstanding cancellation keeps the original admission occupied.
#![cfg(feature = "alloc")]

use gnunet_regex_service::{Admission, Core, Error, Limits, Times, Work};
use gnunet_wire::official::regex::{Request, StringBytes};

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check action and receipt ordering at capacity"
)]
fn cancellation_releases_the_job_slot_only_after_its_own_receipt() -> Result<(), Error> {
    let request = Request::Search {
        string: StringBytes::new(b"anything")?,
    };
    let now = Times {
        monotonic: 1,
        absolute: 2,
    };
    for terminal_first in [true, false] {
        let mut core = Core::new(Limits {
            jobs: 1,
            clients: 2,
            ..Limits::default()
        })?;
        let old = core.attach()?;
        let waiting = core.attach()?;
        assert_eq!(core.handle(&old, request, now)?, Admission::Search);
        let Some(Work::Get { job: original, .. }) = core.next_work()? else {
            return Err(Error::Order);
        };
        core.disconnect(&old)?;
        core.disconnect(&old)?;
        core.get_started(&original)?;
        assert_eq!(core.pending_jobs(), 2);
        assert_eq!(core.retired(&original), Err(Error::Order));

        if terminal_first {
            core.backend_failed(&original)?;
            assert_eq!(core.backend_failed(&original), Err(Error::Stale));
        }
        let Some(Work::Retire {
            job: cancel,
            client,
            target,
        }) = core.next_work()?
        else {
            return Err(Error::Order);
        };
        assert_eq!(client, old);
        assert_eq!(target, original);
        assert_ne!(cancel, original);
        assert_eq!(core.backend_failed(&cancel), Err(Error::Order));
        assert!(core.next_work()?.is_none());
        assert!(!core.release(&old)?);
        assert_eq!(core.handle(&waiting, request, now), Err(Error::Capacity));
        core.retired(&cancel)?;
        assert_eq!(core.retired(&cancel), Err(Error::Stale));
        assert_eq!(core.backend_failed(&original), Err(Error::Stale));
        assert!(core.release(&old)?);

        assert_eq!(core.handle(&waiting, request, now)?, Admission::Search);
        core.disconnect(&waiting)?;
        assert!(
            core.next_work()?.is_none(),
            "a task never issued needs no cancel"
        );
        assert!(core.release(&waiting)?);
        assert!(core.quiescent());
    }
    Ok(())
}

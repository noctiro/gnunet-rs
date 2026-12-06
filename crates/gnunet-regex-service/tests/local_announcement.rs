//! A local publisher reuses one compiled expression and waits for real receipts.
#![cfg(feature = "alloc")]

use gnunet_eddsa::EddsaPrivateKey;
use gnunet_regex::{
    Automaton,
    accept::{ACCEPT_BLOCK_BYTES, ACCEPT_PURPOSE},
};
use gnunet_regex_service::{Core, Error, Limits, Times, Work};
use gnunet_wire::official::regex::{Request, StringBytes};

const EXPRESSION: &[u8] = b"GNVPN0123456789";
const COMPRESSION: u16 = 8;

fn one_announcement_limits() -> Result<Limits, Error> {
    let limits = Limits::default();
    let compiled = Automaton::compile(EXPRESSION, COMPRESSION, limits.compiler)?;
    let announcement_bytes = compiled.retained_bytes()?;
    let block_bytes = compiled.largest_state_block_bytes().max(ACCEPT_BLOCK_BYTES);
    Ok(Limits {
        retained_bytes: announcement_bytes + block_bytes,
        announcement_bytes,
        block_bytes,
        ..limits
    })
}

#[test]
fn compiled_capacity_is_charged_until_the_publisher_retires() -> Result<(), Error> {
    let expression = StringBytes::new(EXPRESSION)?;
    let limits = one_announcement_limits()?;
    for too_small in [
        Limits {
            announcement_bytes: limits.announcement_bytes - 1,
            ..limits
        },
        Limits {
            retained_bytes: limits.retained_bytes - 1,
            ..limits
        },
    ] {
        let mut core = Core::new(too_small)?;
        assert!(matches!(
            core.prepare_local_announcement(expression, COMPRESSION),
            Err(Error::Capacity)
        ));
        assert!(core.quiescent());
    }

    let mut core = Core::new(limits)?;
    let first = core.prepare_local_announcement(expression, COMPRESSION)?;
    assert!(matches!(
        core.prepare_local_announcement(expression, COMPRESSION),
        Err(Error::Capacity)
    ));
    assert!(core.retire_local(&first)?);
    let second = core.prepare_local_announcement(expression, COMPRESSION)?;
    assert!(core.retire_local(&second)?);
    assert!(core.quiescent());
    Ok(())
}

#[test]
fn state_block_over_local_limit_is_refused_before_publication() -> Result<(), Error> {
    let mut core = Core::new(Limits {
        block_bytes: ACCEPT_BLOCK_BYTES,
        ..Limits::default()
    })?;
    assert!(matches!(
        core.prepare_local_announcement(StringBytes::new(b"aX|bY|cZ")?, 1),
        Err(Error::Capacity)
    ));
    assert!(core.quiescent());
    Ok(())
}

#[test]
fn each_local_round_requires_the_original_put_and_sign_completions() -> Result<(), Error> {
    let mut core = Core::new(one_announcement_limits()?)?;
    let publisher = core.prepare_local_announcement(StringBytes::new(EXPRESSION)?, COMPRESSION)?;
    let identity = EddsaPrivateKey::from_seed([42; 32]);
    let peer = *identity.public_key().as_bytes();
    let now = Times {
        monotonic: 8,
        absolute: 15,
    };
    core.set_identity(Some(peer), now)?;
    core.tick(now)?;
    assert!(core.next_work()?.is_none());

    for count in 1..=3 {
        core.announce_local(&publisher, now)?;
        assert_eq!(core.announce_local(&publisher, now), Err(Error::Order));
        assert_eq!(core.local_rounds(&publisher)?, count - 1);
        let mut signed = 0;
        let mut states = 0;
        for _ in 0..128 {
            core.tick(now)?;
            match core.next_work()? {
                Some(Work::Put { job, kind, .. }) => {
                    assert!(matches!(kind, 22 | 23));
                    states += usize::from(kind == 22);
                    assert!(core.put_admitted(&job));
                    core.put_complete(&job)?;
                }
                Some(Work::Sign { job, material, .. }) => {
                    signed += 1;
                    let signature = *identity.sign(ACCEPT_PURPOSE, material)?.as_bytes();
                    core.complete_signature(&job, peer, signature, now)?;
                }
                None => break,
                Some(_) => return Err(Error::Order),
            }
        }
        assert!(signed > 0 && states > 0);
        assert_eq!(core.local_rounds(&publisher)?, count);
        core.set_identity(Some(peer), now)?;
        core.tick(now)?;
        assert!(core.next_work()?.is_none());
    }
    assert!(core.retire_local(&publisher)?);
    assert!(core.quiescent());
    Ok(())
}

#[test]
fn signing_epoch_change_retires_before_dispatching_new_work() -> Result<(), Error> {
    let mut core = Core::new(Default::default())?;
    let publisher = core.prepare_local_announcement(StringBytes::new(b"GNVPN0123456789")?, 8)?;
    let identity = EddsaPrivateKey::from_seed([42; 32]);
    let peer = *identity.public_key().as_bytes();
    let now = Times {
        monotonic: 8,
        absolute: 15,
    };
    core.set_identity(Some(peer), now)?;
    core.announce_local(&publisher, now)?;
    let mut signing = None;
    for _ in 0..128 {
        core.tick(now)?;
        match core.next_work()? {
            Some(Work::Put { job, kind: 22, .. }) => core.put_complete(&job)?,
            Some(Work::Sign { job, material, .. }) => {
                signing = Some((job, *identity.sign(ACCEPT_PURPOSE, material)?.as_bytes()));
                break;
            }
            _ => return Err(Error::Order),
        }
    }
    let (signing_job, signature) = signing.ok_or(Error::Order)?;
    let search = core.attach()?;
    core.handle(
        &search,
        Request::Search {
            string: StringBytes::new(b"search")?,
        },
        now,
    )?;

    core.set_identity(Some(peer), now)?;
    let Some(Work::Retire {
        job: cancel,
        target,
        ..
    }) = core.next_work_with_sign(false)?
    else {
        return Err(Error::Order);
    };
    assert_eq!(target, signing_job);
    core.complete_signature(&signing_job, peer, signature, now)?;
    core.tick(now)?;
    assert!(core.next_wakeup().is_none());
    let Some(Work::Get { job: query, .. }) = core.next_work_with_sign(false)? else {
        return Err(Error::Order);
    };
    core.get_started(&query)?;
    assert!(core.next_work_with_sign(false)?.is_none());

    core.retired(&cancel)?;
    assert_eq!(core.next_wakeup(), Some(now.monotonic));
    core.tick(now)?;
    let Some(Work::Put { job, kind: 22, .. }) = core.next_work_with_sign(false)? else {
        return Err(Error::Order);
    };
    core.put_complete(&job)?;
    assert!(core.retire_local(&publisher)?);
    core.disconnect(&search)?;
    let Some(Work::Retire { job, target, .. }) = core.next_work_with_sign(false)? else {
        return Err(Error::Order);
    };
    assert_eq!(target, query);
    core.retired(&job)?;
    assert!(core.release(&search)?);
    assert!(core.quiescent());
    Ok(())
}

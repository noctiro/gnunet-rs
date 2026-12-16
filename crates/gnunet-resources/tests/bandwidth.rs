//! Driven-clock coverage of the public bandwidth tracker, without a runtime.
use gnunet_resources::BandwidthTracker;
use gnunet_types::{Bandwidth, Bytes, Error, MonoInstant, RelativeTime};

const START: MonoInstant = MonoInstant(0);

#[test]
fn settlement_accounts_for_debt_refunds_and_each_rounded_interval() -> Result<(), Error> {
    let rate = Bandwidth::from_bytes_per_second(10);
    let mut t = BandwidthTracker::new(rate, 1, START);
    assert!(t.consume(START, 12)?);
    assert!(!t.consume(START, -2)?);
    assert!(!t.consume(START, 0)?);
    assert_eq!(t.available(START)?, -10);
    assert_eq!(t.delay_for(START, Bytes(2))?.as_micros(), 1_200_000);
    assert_eq!(t.available(MonoInstant(49_999))?, -10);
    assert_eq!(t.available(MonoInstant(99_999))?, -9);
    assert!(!t.consume(MonoInstant(1_099_999), 1)?);
    assert_eq!(
        t.delay_for(MonoInstant(1_099_999), Bytes(0))?,
        RelativeTime::ZERO
    );
    Ok(())
}

#[test]
fn charge_before_clamping_and_settle_refunds_only_on_demand() -> Result<(), Error> {
    let rate = Bandwidth::from_bytes_per_second(10);
    let late = MonoInstant(10_000_000_000);
    let mut t = BandwidthTracker::new(rate, 0, START);
    assert!(!t.consume(late, 70_000)?);
    assert_eq!(t.available(late)?, 30_000);
    assert!(!t.consume(late, -70_000)?);
    assert!(!t.consume(late, 70_000)?);
    assert_eq!(t.available(late)?, 30_000);
    assert_eq!(t.available(MonoInstant(20_000_000_000))?, 65_536);
    Ok(())
}

#[test]
fn quota_updates_settle_the_old_rate_then_restrict_credit() -> Result<(), Error> {
    let fast = Bandwidth::from_bytes_per_second(100_000);
    let slow = Bandwidth::from_bytes_per_second(1);
    let mut t = BandwidthTracker::new(fast, 2, START);
    assert_eq!(t.available(MonoInstant(3_000_000))?, 200_000);
    t.update_quota(MonoInstant(3_000_000), slow)?;
    assert_eq!(t.rate(), slow);
    assert_eq!(t.available(MonoInstant(3_000_000))?, 65_536);
    assert!(t.consume(MonoInstant(3_000_000), 65_546)?);
    t.update_quota(MonoInstant(4_000_000), Bandwidth::ZERO)?;
    assert_eq!(
        t.delay_for(MonoInstant(5_000_000), Bytes(0))?,
        RelativeTime::FOREVER
    );
    t.update_quota(MonoInstant(6_000_000), fast)?;
    assert_eq!(t.available(MonoInstant(6_000_000))?, -9);
    assert_eq!(
        t.delay_for(MonoInstant(6_000_000), Bytes(1))?.as_micros(),
        100
    );
    Ok(())
}

#[test]
fn excess_notice_is_one_shot_and_follows_only_current_authority() -> Result<(), Error> {
    let rate = Bandwidth::from_bytes_per_second(10_000);
    let mut t = BandwidthTracker::new(Bandwidth::ZERO, 1, START);
    t.watch_excess(START)?;
    assert_eq!(t.excess_deadline(), None);
    t.update_quota(START, rate)?;
    // The reference scheduler rounds down to seconds, not microseconds.
    assert_eq!(t.excess_deadline(), Some(MonoInstant(6_000_000)));
    assert!(t.consume(START, 10_000)?);
    assert_eq!(t.excess_deadline(), Some(MonoInstant(7_000_000)));
    assert!(!t.take_excess(MonoInstant(6_000_000))?);
    assert!(t.take_excess(MonoInstant(7_000_000))?);
    assert!(!t.take_excess(MonoInstant(7_000_000))?);
    assert_eq!(t.available(MonoInstant(8_000_000))?, 65_536);
    assert_eq!(t.excess_deadline(), None);
    assert!(!t.consume(MonoInstant(8_000_000), -1)?);
    assert_eq!(t.excess_deadline(), Some(MonoInstant(8_000_000)));
    t.stop_excess();
    t.update_quota(MonoInstant(8_000_000), rate)?;
    assert!(!t.take_excess(MonoInstant(8_000_000))?);
    Ok(())
}

#[test]
fn rollback_and_overflow_commit_neither_time_nor_balance_nor_notice() -> Result<(), Error> {
    let rate = Bandwidth::from_bytes_per_second(1);
    let mut t = BandwidthTracker::new(rate, 1, START);
    t.watch_excess(START)?;
    assert!(!t.consume(MonoInstant(500_000), -1)?);
    let due = t.excess_deadline();
    let early = MonoInstant(499_999);
    assert_eq!(t.consume(early, 4), Err(Error::TimeUncertain));
    assert_eq!(
        t.update_quota(early, Bandwidth::MAX),
        Err(Error::TimeUncertain)
    );
    assert_eq!(t.take_excess(early), Err(Error::TimeUncertain));
    assert_eq!(
        t.delay_for(MonoInstant(9_000_000), Bytes(u64::MAX)),
        Err(Error::Overflow)
    );
    assert_eq!(t.excess_deadline(), due);
    assert_eq!(t.rate(), rate);
    assert_eq!(t.available(MonoInstant(1_000_000))?, 2);
    assert!(t.consume(MonoInstant(1_000_000), i64::MAX)?);
    assert_eq!(t.consume(MonoInstant(2_000_000), 3), Err(Error::Overflow));
    assert_eq!(t.available(MonoInstant(1_000_000))?, 2 - i64::MAX);
    Ok(())
}

#[test]
fn extreme_credits_and_unreachable_wakes_remain_bounded() -> Result<(), Error> {
    let mut t = BandwidthTracker::new(Bandwidth::MAX, u32::MAX, START);
    assert!(t.consume(START, i64::MAX)?);
    assert_eq!(t.available(MonoInstant(u64::MAX))?, i64::MAX);
    let mut t = BandwidthTracker::new(
        Bandwidth::from_bytes_per_second(1),
        0,
        MonoInstant(u64::MAX),
    );
    t.watch_excess(MonoInstant(u64::MAX))?;
    assert_eq!(t.excess_deadline(), None);
    assert!(!t.consume(MonoInstant(u64::MAX), i64::MIN)?);
    assert_eq!(t.consume(MonoInstant(u64::MAX), -1), Err(Error::Overflow));
    assert_eq!(t.available(MonoInstant(u64::MAX))?, 65_536);
    Ok(())
}

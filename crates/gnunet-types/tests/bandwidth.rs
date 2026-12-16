//! The public network field and the arithmetic at the resource boundary.
use gnunet_types::{Bandwidth, Bytes, Duration, Error, RelativeTime};

#[test]
fn rates_compare_in_host_order_and_use_explicit_sum_semantics() -> Result<(), Error> {
    let first = Bandwidth::from_be_bytes([0, 0, 1, 0]);
    let second = Bandwidth::from_bytes_per_second(255);
    assert_eq!(first.bytes_per_second(), 256);
    assert_eq!(first.min(second), second);
    assert_eq!(second.max(first), first);
    assert_eq!(first.checked_add(second)?.to_be_bytes(), [0, 0, 1, 255]);
    let one = Bandwidth::from_bytes_per_second(1);
    assert_eq!(Bandwidth::MAX.checked_add(one), Err(Error::Overflow));
    assert_eq!(Bandwidth::MAX.wrapping_add(one), Bandwidth::ZERO);
    Ok(())
}

#[test]
fn rate_conversions_preserve_rounding_and_do_not_wrap() -> Result<(), Error> {
    let rate = Bandwidth::from_bytes_per_second(3);
    assert_eq!(rate.available_for(Duration(499_999))?, Bytes(1));
    assert_eq!(rate.available_for(Duration(500_000))?, Bytes(2));
    assert_eq!(rate.delay_for(Bytes(2))?.as_micros(), 666_666);
    assert_eq!(Bandwidth::ZERO.delay_for(Bytes(0))?, RelativeTime::FOREVER);
    assert_eq!(Bandwidth::ZERO.available_for(Duration(u64::MAX))?, Bytes(0));
    let million = Bandwidth::from_bytes_per_second(1_000_000);
    assert_eq!(million.available_for(Duration(u64::MAX))?, Bytes(u64::MAX));
    assert_eq!(
        million.delay_for(Bytes(u64::MAX - 1))?.as_micros(),
        u64::MAX - 1
    );
    assert_eq!(million.delay_for(Bytes(u64::MAX)), Err(Error::Overflow));
    assert_eq!(rate.delay_for(Bytes(u64::MAX)), Err(Error::Overflow));
    assert_eq!(
        Bandwidth::MAX.available_for(Duration(u64::MAX)),
        Err(Error::Overflow)
    );
    Ok(())
}

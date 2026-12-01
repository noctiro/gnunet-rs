//! Native serialization and merge contracts for retained Bloom groups.
#![cfg(feature = "alloc")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check serialized bytes and callback behavior"
)]

use gnunet_block::{
    BlockType, ReturnValue,
    bloom::NativeEndian,
    plugins::{Context, GroupSizing, Plugin},
};
use gnunet_types::Error;

#[test]
fn restore_keeps_the_nonce_on_size_mismatch_and_distinguishes_missing_groups() -> Result<(), Error>
{
    let context = Context::new(&[Plugin::Test, Plugin::Fs], NativeEndian::Big);
    let kind = BlockType::TEST;
    let raw = [0x12, 0x34, 0x56, 0x78, 0xff];
    let mut group = context
        .create_owned_group(kind, GroupSizing::FilterBytes(2), Some(&raw), 0)?
        .ok_or(Error::NotReady)?;
    assert_eq!(group.as_serialized()?, &[0x12, 0x34, 0x56, 0x78, 0, 0]);

    let original = group.try_duplicate()?;
    let digest = gnunet_crypto::hash512(b"result");
    assert!(!group.as_group_mut().test_and_set(&digest));
    assert_ne!(group.as_serialized()?, original.as_serialized()?);
    assert_eq!(group.as_serialized()?[..4], raw[..4]);
    assert_eq!(original.as_serialized()?, &[0x12, 0x34, 0x56, 0x78, 0, 0]);

    assert!(matches!(
        context.create_owned_group(kind, GroupSizing::FilterBytes(1), Some(&raw[..3]), 0),
        Err(Error::Truncated)
    ));
    assert!(
        context
            .create_owned_group(BlockType::FS_DBLOCK, GroupSizing::FilterBytes(0), None, 0)?
            .is_none()
    );
    let mut inactive = context
        .create_owned_group(kind, GroupSizing::FilterBytes(0), None, 0x1234_5678)?
        .ok_or(Error::NotFound)?;
    assert_eq!(inactive.as_serialized(), Err(Error::NotReady));
    assert!(inactive.as_group_mut().test_and_set(&digest));
    Ok(())
}

#[test]
fn merge_uses_numeric_nonce_without_mutating_the_source() -> Result<(), Error> {
    let little = Context::new(&[Plugin::Test], NativeEndian::Little);
    let big = Context::new(&[Plugin::Test], NativeEndian::Big);
    let size = GroupSizing::FilterBytes(1);
    let kind = BlockType::TEST;
    let left_bytes = [0x78, 0x56, 0x34, 0x12, 0x0f];
    let right_bytes = [0x12, 0x34, 0x56, 0x78, 0xf0];
    let mut left = little
        .create_owned_group(kind, size, Some(&left_bytes), 0)?
        .ok_or(Error::NotReady)?;
    let right = big
        .create_owned_group(kind, size, Some(&right_bytes), 0)?
        .ok_or(Error::NotReady)?;
    let mismatched = big
        .create_owned_group(kind, size, Some(&left_bytes), 0)?
        .ok_or(Error::NotReady)?;
    assert_eq!(left.merge_from(&mismatched)?, ReturnValue::No);
    assert_eq!(left.as_serialized()?, &left_bytes);
    assert_eq!(left.merge_from(&right)?, ReturnValue::Yes);
    assert_eq!(left.as_serialized()?, &[0x78, 0x56, 0x34, 0x12, 0xff]);
    assert_eq!(right.as_serialized()?, &right_bytes);
    Ok(())
}

use super::{FramePool, FrameSlot, StageError};
use gnunet_types::Error;

const CAPACITY: u16 = 8;
const LENGTH: usize = CAPACITY as usize;
const FRAME: &[u8; LENGTH] = b"retained";

fn stage_after_rollback(pool: &mut FramePool<'_, '_>) -> Result<(), StageError> {
    let slot = pool.stage(LENGTH, |output| {
        assert_eq!(
            output, &[0; LENGTH],
            "reused slot must contain no draft bytes"
        );
        output.copy_from_slice(FRAME);
        Ok(())
    })?;
    assert_eq!(pool.slot(slot.0).bytes.as_slice(), FRAME);
    pool.discard(slot);
    Ok(())
}

#[test]
fn rejected_writer_erases_draft_and_preserves_slot() -> Result<(), StageError> {
    let mut buffer = [0; LENGTH];
    let mut slots = [FrameSlot::new(&mut buffer)];
    let mut pool = FramePool::new(&mut slots, CAPACITY).map_err(StageError::Storage)?;

    assert!(matches!(
        pool.stage(LENGTH, |output| {
            output.fill(0x5a);
            Err(Error::Authentication)
        }),
        Err(StageError::Write(Error::Authentication)),
    ));
    stage_after_rollback(&mut pool)
}

#[cfg(panic = "unwind")]
#[test]
#[expect(
    clippy::panic,
    reason = "Inject a writer panic to verify draft rollback"
)]
fn unwinding_writer_erases_draft_and_preserves_slot() -> Result<(), StageError> {
    extern crate std;

    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};

    let mut buffer = [0; LENGTH];
    let mut slots = [FrameSlot::new(&mut buffer)];
    let mut pool = FramePool::new(&mut slots, CAPACITY).map_err(StageError::Storage)?;

    let result = catch_unwind(AssertUnwindSafe(|| {
        pool.stage(LENGTH, |output| {
            output.fill(0x5a);
            panic_any("test writer interrupted");
        })
    }));
    assert!(matches!(result, Err(ref payload)
        if payload.downcast_ref::<&str>() == Some(&"test writer interrupted")));
    stage_after_rollback(&mut pool)
}

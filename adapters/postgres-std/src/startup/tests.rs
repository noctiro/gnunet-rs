use super::until_stop;
use std::{cell::Cell, future, io, pin::pin, task::Poll};

#[test]
fn stop_interrupts_a_pending_startup_turn() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let polls = Cell::new(0);
            let work = future::poll_fn(|_| {
                polls.set(polls.get() + 1);
                Poll::<()>::Pending
            });
            let stop = pin!(tokio::task::yield_now());
            assert_eq!(until_stop(stop, work).await, None);
            assert_eq!(polls.get(), 1);
        });
    Ok(())
}

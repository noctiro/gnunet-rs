//! One original managed-parent writer retained outside the static PROGRAM task.
use crate::Failure;
use gnunet_service_startup::{ReadyStatus, ReadyWriter};
use std::{
    cell::RefCell,
    future::{Future, poll_fn},
    io,
    rc::Rc,
    task::{Context, Poll},
};
enum State {
    Unmanaged,
    Pending(ReadyWriter),
    Retired,
}
/// This shared owner holds the actual native writer, not reconstructible metadata.
/// Cancelling a scheduled future preserves its original pipe and native intent.
pub(super) struct Owner(Rc<RefCell<State>>);
pub(super) fn prepare(
    writer: Option<ReadyWriter>,
) -> (Owner, impl Future<Output = Result<(), Failure>> + 'static) {
    let state = Rc::new(RefCell::new(match writer {
        Some(writer) => State::Pending(writer),
        None => State::Unmanaged,
    }));
    let notification = state.clone();
    (Owner(state), async move {
        poll_fn(|cx| poll(&notification, cx)).await
    })
}
fn poll(state: &Rc<RefCell<State>>, cx: &mut Context<'_>) -> Poll<Result<(), Failure>> {
    let mut slot = state.borrow_mut();
    match &mut *slot {
        State::Unmanaged => {}
        State::Retired => {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "original EXIT readiness already retired",
            )
            .into()));
        }
        State::Pending(writer) => {
            writer.begin(ReadyStatus::AcceptRegistered)?;
            match writer.poll_signal(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Ready(Ok(_)) => {}
            }
        }
    }
    let original = std::mem::replace(&mut *slot, State::Retired);
    drop(slot);
    drop(original);
    Poll::Ready(Ok(()))
}
impl Owner {
    /// Retire the scheduled notification and recover its original writer.
    pub(super) fn into_writer(self) -> Option<ReadyWriter> {
        match self.0.replace(State::Retired) {
            State::Pending(writer) => Some(writer),
            State::Unmanaged | State::Retired => None,
        }
    }
}

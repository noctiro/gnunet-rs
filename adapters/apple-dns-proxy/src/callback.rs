//! SDK callback containment and separately observed final argument disposal.
use super::completion::{Publisher, dispose_panic};
use std::{
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Mutex,
};

/// Drop the operation's native loans before waking disposal; keep the owner's
/// lease through any reentrant wake.
pub(super) struct Callback<T, C, L> {
    publisher: Mutex<Option<Publisher<io::Result<T>>>>,
    context: C,
    _disposed: Publisher<()>,
    _lease: L,
}
impl<T, C, L> Callback<T, C, L> {
    pub(super) fn new(
        publisher: Publisher<io::Result<T>>,
        context: C,
        disposed: Publisher<()>,
        lease: L,
    ) -> Self {
        Self {
            publisher: Mutex::new(Some(publisher)),
            context,
            _disposed: disposed,
            _lease: lease,
        }
    }
    pub(super) fn invoke(&self, result: impl FnOnce(&C) -> io::Result<T>) {
        // No SDK callback may unwind into Objective-C. Taking the unique
        // publisher first also makes duplicate invocations inert.
        contain(|| {
            let publisher = self
                .publisher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            let Some(publisher) = publisher else {
                return;
            };
            let result = match catch_unwind(AssertUnwindSafe(|| result(&self.context))) {
                Ok(result) => result,
                Err(payload) => {
                    dispose_panic(payload);
                    Err(io::Error::other("native DNS callback processing panicked"))
                }
            };
            publisher.publish(result);
        });
    }
}

// block2 cannot express native thread-safe blocks. Check captured Rust state
// before erasing each closure into its native Block signature.
pub(super) fn thread_safe<F: Send + Sync>(callback: F) -> F {
    callback
}

fn contain(body: impl FnOnce()) {
    if let Err(payload) = catch_unwind(AssertUnwindSafe(body)) {
        dispose_panic(payload);
    }
}

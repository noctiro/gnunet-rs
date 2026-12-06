//! Fixed original-request loans survive lost poll owners and pending approvals.
use super::{
    Finished, MAX_OPERATIONS, ReplacementPolicy, delegate::Delegate, sdk, state::Progress,
};
use crate::completion::Publisher;
use block2::RcBlock;
use objc2::{rc::Retained, runtime::AnyObject};
use objc2_foundation::NSString;
use std::{cell::RefCell, io, rc::Rc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Key {
    slot: usize,
    generation: u64,
}
enum Stage {
    Reserved,
    Submitted(Submitted),
    Retiring,
}
struct Submitted {
    loan: Loan,
    callbacks: Callbacks,
}
pub(super) struct Callbacks {
    pub identifier: Retained<NSString>,
    pub replacement: ReplacementPolicy,
    pub progress: Rc<Progress>,
    pub publish: Publisher<io::Result<Finished>>,
    pub release: Release,
}
struct Record {
    key: Key,
    identifier: String,
    stage: Stage,
}
struct Registry {
    generation: u64,
    entries: [Option<Record>; MAX_OPERATIONS],
}
thread_local! {
    static REGISTRY: RefCell<Registry> = RefCell::new(Registry {
        generation: 0, entries: std::array::from_fn(|_|None)
    });
}
pub(super) struct Reservation {
    key: Key,
    committed: bool,
}
pub(super) fn reserve(identifier: &str) -> io::Result<Reservation> {
    REGISTRY.with(|registry| {
        let mut registry = registry.borrow_mut();
        if registry
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.identifier == identifier)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "system-extension request for this bundle is still pending",
            ));
        }
        let slot = registry
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "original system-extension callback capacity is exhausted",
                )
            })?;
        let generation = registry
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("system-extension request generation overflow"))?;
        let key = Key { slot, generation };
        registry.generation = generation;
        registry.entries[slot] = Some(Record {
            key,
            identifier: identifier.to_owned(),
            stage: Stage::Reserved,
        });
        Ok(Reservation {
            key,
            committed: false,
        })
    })
}
impl Reservation {
    pub(super) fn submit(
        self,
        request: Retained<sdk::Request>,
        delegate: Delegate,
        callbacks: Callbacks,
        disposed: Publisher<()>,
    ) -> io::Result<()> {
        let manager = sdk::manager()?;
        let submitted = request.clone();
        self.commit(request, delegate, callbacks, disposed)?;
        sdk::submit(&manager, &submitted);
        Ok(())
    }
    fn commit(
        mut self,
        request: Retained<sdk::Request>,
        delegate: Delegate,
        callbacks: Callbacks,
        disposed: Publisher<()>,
    ) -> io::Result<()> {
        REGISTRY.with(|registry| {
            let mut registry = registry.borrow_mut();
            let record = registry.entries[self.key.slot]
                .as_mut()
                .filter(|entry| entry.key == self.key && matches!(entry.stage, Stage::Reserved))
                .ok_or_else(|| io::Error::other("original extension reservation disappeared"))?;
            record.stage = Stage::Submitted(Submitted {
                loan: Loan {
                    request,
                    delegate,
                    _release: ReleaseSlot(self.key),
                    _disposed: disposed,
                },
                callbacks,
            });
            Ok::<_, io::Error>(())
        })?;
        self.committed = true;
        Ok(())
    }
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.committed {
            clear(self.key);
        }
    }
}
/// A callback is authoritative only for the original delegate and request pair.
#[derive(Clone, Copy)]
pub(super) struct Origin<'callback> {
    pub delegate: &'callback AnyObject,
    pub request: &'callback sdk::Request,
}
impl Origin<'_> {
    fn matches(self, entry: &Record) -> bool {
        let Stage::Submitted(submitted) = &entry.stage else {
            return false;
        };
        std::ptr::eq(submitted.loan.delegate.as_object(), self.delegate)
            && std::ptr::eq(&*submitted.loan.request, self.request)
    }

    fn read<T>(self, read: impl FnOnce(&Callbacks) -> T) -> Option<T> {
        REGISTRY.with(|registry| {
            let registry = registry.borrow();
            let entry = registry
                .entries
                .iter()
                .flatten()
                .find(|e| self.matches(e))?;
            let Stage::Submitted(submitted) = &entry.stage else {
                return None;
            };
            Some(read(&submitted.callbacks))
        })
    }

    pub(super) fn progress(self) -> Option<Rc<Progress>> {
        self.read(|state| Rc::clone(&state.progress))
    }

    pub(super) fn replacement(self) -> Option<(Retained<NSString>, ReplacementPolicy)> {
        self.read(|state| (state.identifier.clone(), state.replacement))
    }

    pub(super) fn finish(self, result: impl FnOnce() -> io::Result<Finished>) {
        let Some(Submitted { loan, callbacks }) = self.take() else {
            return;
        };
        let Callbacks {
            release,
            progress,
            publish,
            ..
        } = callbacks;
        // A result conversion or a Rust wake can reenter. Keep the loans
        // private until all callback work, including unwinding, has ended.
        let _deferred = release.stage(loan);
        progress.finish();
        publish.publish(result());
    }

    fn take(self) -> Option<Submitted> {
        REGISTRY.with(|registry| {
            let mut registry = registry.borrow_mut();
            let entry = registry
                .entries
                .iter_mut()
                .flatten()
                .find(|entry| self.matches(entry))?;
            match std::mem::replace(&mut entry.stage, Stage::Retiring) {
                Stage::Submitted(submitted) => Some(submitted),
                _ => None,
            }
        })
    }
}
fn clear(key: Key) {
    // Outstanding approval requests can outlive the poll owner and the main
    // application loop. TLS teardown is process exit, not a native receipt;
    // releasing the last loan must not re-enter a destroyed TLS registry.
    let removed = REGISTRY.try_with(|registry| {
        let mut registry = registry.borrow_mut();
        if registry.entries[key.slot]
            .as_ref()
            .is_some_and(|entry| entry.key == key)
        {
            registry.entries[key.slot].take()
        } else {
            None
        }
    });
    drop(removed);
}
struct ReleaseSlot(Key);
impl Drop for ReleaseSlot {
    fn drop(&mut self) {
        clear(self.0);
    }
}
struct Loan {
    request: Retained<sdk::Request>,
    delegate: Delegate,
    _release: ReleaseSlot,
    // Final publication can become observable only after both native retains
    // and the original bounded registry reservation have been released.
    _disposed: Publisher<()>,
}
pub(super) struct Release {
    loan: Rc<RefCell<Option<Loan>>>,
    block: RcBlock<dyn Fn()>,
}
struct DeferredRelease(RcBlock<dyn Fn()>);

impl Drop for DeferredRelease {
    fn drop(&mut self) {
        sdk::defer_release(&self.0);
    }
}

impl Release {
    pub(super) fn reserve() -> Self {
        let loan = Rc::new(RefCell::new(None));
        let retained = Rc::clone(&loan);
        let block = RcBlock::new(move || {
            let _keep_original_loan = &retained;
        });
        Self { loan, block }
    }
    fn stage(self, loan: Loan) -> DeferredRelease {
        self.loan.replace(Some(loan));
        DeferredRelease(self.block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_requires_both_original_objects_until_terminal_retirement() -> io::Result<()> {
        objc2::rc::autoreleasepool(|_| {
            let name = "org.example.original-callback";
            let identifier = NSString::from_str(name);
            let request = sdk::request(&identifier, sdk::Kind::Activate)?;
            let mismatch = sdk::request(&identifier, sdk::Kind::Activate)?;
            let (delegate, object) = Delegate::unsubmitted()?;
            let (_foreign, foreign) = Delegate::unsubmitted()?;
            sdk::set_delegate(&request, &delegate);
            assert!(sdk::has_delegate(&request, &object));
            let (result, publish, disposed) = crate::lifetime::reserve();
            let progress = Rc::new(Progress::default());
            reserve(name)?.commit(
                request.clone(),
                delegate,
                Callbacks {
                    identifier,
                    replacement: ReplacementPolicy::Reject,
                    progress: Rc::clone(&progress),
                    publish,
                    release: Release::reserve(),
                },
                disposed,
            )?;

            let original = Origin {
                delegate: &object,
                request: &request,
            };
            assert!(
                original
                    .progress()
                    .is_some_and(|p| Rc::ptr_eq(&p, &progress))
            );
            assert!(
                Origin {
                    delegate: &foreign,
                    ..original
                }
                .take()
                .is_none()
            );
            assert!(
                Origin {
                    request: &mismatch,
                    ..original
                }
                .take()
                .is_none()
            );

            let retired = original
                .take()
                .ok_or_else(|| io::Error::other("original callback lost"))?;
            assert!(original.progress().is_none());
            assert!(original.take().is_none());
            assert!(reserve(name).is_err_and(|e| e.kind() == io::ErrorKind::AlreadyExists));
            drop(retired);
            drop(result);
            drop(reserve(name)?);
            Ok(())
        })
    }

    #[test]
    fn pending_original_capacity_and_bundle_exclusivity_are_bounded() -> std::io::Result<()> {
        let first = reserve("org.example.original")?;
        assert!(
            reserve("org.example.original")
                .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists)
        );
        let mut remaining = Vec::new();
        for i in 1..MAX_OPERATIONS {
            remaining.push(reserve(&format!("org.example.original{i}"))?);
        }
        assert!(
            reserve("org.example.full")
                .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock)
        );
        drop(first);
        let replacement = reserve("org.example.original")?;
        drop(remaining);
        drop(replacement);
        Ok(())
    }
}

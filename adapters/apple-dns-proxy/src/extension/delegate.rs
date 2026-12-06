//! SystemExtensions delegate ABI. The request registry owns all Rust state.
use super::{Finished, ReplacementDecision, contain, registry::Origin, sdk};
use crate::native_class::NativeClass;
use objc2::{
    ClassType, MainThreadMarker, msg_send,
    rc::Retained,
    runtime::{AnyClass, AnyObject, ClassBuilder, NSObject, Sel},
    sel,
};
use objc2_foundation::NSError;
use std::io;

static CLASS: NativeClass = NativeClass::new();

pub(super) struct Delegate(Retained<AnyObject>);

impl Delegate {
    pub(super) fn new(_main: MainThreadMarker) -> io::Result<Self> {
        Self::allocate()
    }

    #[expect(
        unsafe_code,
        reason = "Allocate only the registered ivar-free NSObject subclass"
    )]
    fn allocate() -> io::Result<Self> {
        let class = class()?;
        // SAFETY: The registered class inherits NSObject's unchanged +1
        // `new` and initializer. It has no thread-affine instance state.
        let object: Option<Retained<AnyObject>> = unsafe { msg_send![class, new] };
        object
            .map(Self)
            .ok_or_else(|| io::Error::other("system-extension delegate allocation failed"))
    }

    pub(super) fn as_object(&self) -> &AnyObject {
        &self.0
    }

    #[cfg(test)]
    pub(super) fn unsubmitted() -> io::Result<(Self, Retained<AnyObject>)> {
        let delegate = Self::allocate()?;
        let object = delegate.0.clone();
        Ok((delegate, object))
    }
}

fn class() -> io::Result<&'static AnyClass> {
    CLASS.get_or_register(build_class)
}

#[expect(
    unsafe_code,
    reason = "Register the exact required OSSystemExtensionRequestDelegate IMP signatures"
)]
fn build_class() -> io::Result<ClassBuilder> {
    let mut class =
        ClassBuilder::new(c"GNUnetSystemExtensionRequestDelegate", NSObject::class())
            .ok_or_else(|| io::Error::other("system-extension delegate class allocation failed"))?;
    if !class.add_protocol(sdk::delegate_protocol()?) {
        return Err(io::Error::other(
            "system-extension delegate protocol registration failed",
        ));
    }
    // SAFETY: These are the four methods in SystemExtensions.h. NSInteger
    // parameters and results use isize; borrowed objects remain SDK-owned.
    unsafe {
        class.add_method(
            sel!(request:actionForReplacingExtension:withExtension:),
            replacement as extern "C-unwind" fn(_, _, _, _, _) -> _,
        );
        class.add_method(
            sel!(requestNeedsUserApproval:),
            approval as extern "C-unwind" fn(_, _, _),
        );
        class.add_method(
            sel!(request:didFinishWithResult:),
            finished as extern "C-unwind" fn(_, _, _, _),
        );
        class.add_method(
            sel!(request:didFailWithError:),
            failed as extern "C-unwind" fn(_, _, _, _),
        );
    }
    Ok(class)
}

fn origin<'callback>(
    delegate: &'callback AnyObject,
    request: &'callback sdk::Request,
) -> Option<Origin<'callback>> {
    // Native requests target the main queue. Never consult another thread's
    // registry if a caller invokes a delegate selector off that queue.
    MainThreadMarker::new().map(|_| Origin { delegate, request })
}

extern "C-unwind" fn replacement(
    delegate: &AnyObject,
    _selector: Sel,
    request: &sdk::Request,
    existing: &sdk::Properties,
    proposed: &sdk::Properties,
) -> isize {
    contain(0, || {
        let Some(origin) = origin(delegate, request) else {
            return 0;
        };
        let Some((identifier, policy)) = origin.replacement() else {
            return 0;
        };
        // SystemExtensions supplies properties for the same team and bundle.
        // Check both bundle IDs independently before applying local policy.
        let same = sdk::same_identifier(existing, &identifier)
            && sdk::same_identifier(proposed, &identifier);
        let (old, old_short) = sdk::versions(existing);
        let (new, new_short) = sdk::versions(proposed);
        let versions = old
            .zip(old_short)
            .zip(new.zip(new_short))
            .map(|((a, b), (c, d))| [a, b, c, d]);
        let decision = policy.decide(same, versions);
        let Some(progress) = origin.progress() else {
            return 0;
        };
        progress.replacement(old, new, decision);
        isize::from(decision == ReplacementDecision::Upgrade)
    })
}

extern "C-unwind" fn approval(delegate: &AnyObject, _selector: Sel, request: &sdk::Request) {
    contain((), || {
        if let Some(progress) = origin(delegate, request).and_then(Origin::progress) {
            progress.approval();
        }
    });
}

extern "C-unwind" fn finished(
    delegate: &AnyObject,
    _selector: Sel,
    request: &sdk::Request,
    result: isize,
) {
    contain((), || {
        if let Some(origin) = origin(delegate, request) {
            origin.finish(|| match result {
                0 => Ok(Finished::Completed),
                1 => Ok(Finished::AfterReboot),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unknown system-extension completion disposition",
                )),
            });
        }
    });
}

extern "C-unwind" fn failed(
    delegate: &AnyObject,
    _selector: Sel,
    request: &sdk::Request,
    error: &NSError,
) {
    contain((), || {
        if let Some(origin) = origin(delegate, request) {
            origin.finish(|| {
                crate::error::error_result(std::ptr::from_ref(error).cast_mut()).and_then(|()| {
                    Err(io::Error::other(
                        "native extension failure supplied no NSError",
                    ))
                })
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_conforms_to_sdk_delegate_protocol() -> io::Result<()> {
        let protocol = sdk::delegate_protocol()?;
        assert_eq!(protocol.name(), c"OSSystemExtensionRequestDelegate");
        assert!(class()?.conforms_to(protocol));
        Ok(())
    }
}

//! The macOS system extension's original Objective-C principal class.
use super::{
    PROVIDER_CLASS_NAME, bridge,
    native::{IncomingFlow, NativeProvider, StartCompletion, StopCompletion, boundary, fail_start},
};
use crate::native_class::NativeClass;
use block2::Block;
use objc2::{
    runtime::{AnyClass, AnyObject, Bool, ClassBuilder, Sel},
    sel,
};
use objc2_foundation::{NSDictionary, NSError, NSString, NSUTF8StringEncoding, ns_string};
use std::{ffi::CString, io, path::PathBuf};

static CLASS: NativeClass = NativeClass::new();

extern "C-unwind" fn start_proxy(
    this: &AnyObject,
    _cmd: Sel,
    options: Option<&NSDictionary<NSString, AnyObject>>,
    completion: &Block<dyn Fn(*mut NSError)>,
) {
    boundary(
        || fail_start(completion),
        || {
            let Ok(callback) = StartCompletion::copy(completion) else {
                fail_start(completion);
                return;
            };
            let result = configuration(options).and_then(|configuration| {
                let provider = NativeProvider::retain(this)?;
                let bridge = bridge::registered().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotConnected,
                        "DNS provider has no controller",
                    )
                })?;
                bridge.start(provider, configuration, callback);
                Ok(())
            });
            if let Err(error) = result
                && let Some(bridge) = bridge::registered()
            {
                bridge.failed_start(error);
            }
        },
    );
}

extern "C-unwind" fn stop_proxy(
    this: &AnyObject,
    _cmd: Sel,
    reason: isize,
    completion: &Block<dyn Fn()>,
) {
    boundary(
        || {
            if let Ok(provider) = NativeProvider::retain(this) {
                provider.cancel();
            }
        },
        || {
            let Ok(provider) = NativeProvider::retain(this) else {
                return;
            };
            let Ok(callback) = StopCompletion::copy(completion) else {
                provider.cancel();
                return;
            };
            match bridge::registered() {
                Some(bridge) => {
                    if let Err(provider) = bridge.stop(provider, reason, callback) {
                        provider.cancel();
                    }
                }
                None => provider.cancel(),
            }
        },
    );
}

extern "C-unwind" fn handle_flow(this: &AnyObject, _cmd: Sel, flow: &AnyObject) -> Bool {
    accept(this, flow)
}

extern "C-unwind" fn handle_udp(
    this: &AnyObject,
    _cmd: Sel,
    flow: &AnyObject,
    _endpoint: &AnyObject,
) -> Bool {
    accept(this, flow)
}

fn accept(this: &AnyObject, flow: &AnyObject) -> Bool {
    Bool::new(boundary(
        || false,
        || {
            let Some(bridge) = bridge::registered() else {
                return false;
            };
            let Ok(provider) = NativeProvider::retain(this) else {
                return false;
            };
            let Some(native) = IncomingFlow::retain(flow) else {
                return false;
            };
            bridge.accept(&provider, native)
        },
    ))
}

#[expect(
    unsafe_code,
    reason = "Register the exact Objective-C signatures from NEDNSProxyProvider.h"
)]
fn build_class() -> io::Result<ClassBuilder> {
    super::availability::check()?;
    let superclass = AnyClass::get(c"NEDNSProxyProvider").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "native DNS proxy provider class unavailable",
        )
    })?;
    let name = CString::new(PROVIDER_CLASS_NAME).map_err(io::Error::other)?;
    let mut class = ClassBuilder::new(&name, superclass)
        .ok_or_else(|| io::Error::other("DNS proxy provider class could not be allocated"))?;
    // SAFETY: NEDNSProxyProvider.h declares these four instance selectors with
    // the given parameter and return types. BOOL uses objc2's native encoding;
    // the modern UDP selector's nw_endpoint_t is an Objective-C object. The
    // subclass has no Rust ivars and all entry points contain Rust panics.
    unsafe {
        class.add_method(
            sel!(startProxyWithOptions:completionHandler:),
            start_proxy as extern "C-unwind" fn(_, _, _, _),
        );
        class.add_method(
            sel!(stopProxyWithReason:completionHandler:),
            stop_proxy as extern "C-unwind" fn(_, _, _, _),
        );
        class.add_method(
            sel!(handleNewFlow:),
            handle_flow as extern "C-unwind" fn(_, _, _) -> _,
        );
        class.add_method(
            sel!(handleNewUDPFlow:initialRemoteFlowEndpoint:),
            handle_udp as extern "C-unwind" fn(_, _, _, _) -> _,
        );
    }
    Ok(class)
}

pub(super) fn register() -> io::Result<()> {
    CLASS.get_or_register(build_class).map(|_| ())
}

#[expect(
    unsafe_code,
    reason = "Borrow bounded UTF-8 owned by the retained NSString"
)]
fn configuration(options: Option<&NSDictionary<NSString, AnyObject>>) -> io::Result<PathBuf> {
    let value = options
        .and_then(|options| options.objectForKey(ns_string!("GNUNET_CONFIG")))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS provider requires GNUNET_CONFIG",
            )
        })?;
    let value = value.downcast::<NSString>().map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "GNUNET_CONFIG is not a string")
    })?;
    if value.length() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "GNUNET_CONFIG exceeds its bound",
        ));
    }
    let length = value.lengthOfBytesUsingEncoding(NSUTF8StringEncoding);
    let bytes = value.UTF8String();
    if length == 0 || length > 4096 || bytes.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "GNUNET_CONFIG is not bounded UTF-8",
        ));
    }
    // SAFETY: NSString owns this UTF-8 representation for the live local borrow;
    // its exact encoding length was checked before any Rust allocation.
    let bytes = unsafe { std::slice::from_raw_parts(bytes.cast::<u8>(), length) };
    let text = std::str::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UTF-8 GNUNET_CONFIG"))?;
    let path = PathBuf::from(text);
    super::native::configuration_path(&path)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_installs_the_original_provider_overrides() -> io::Result<()> {
        register()?;
        let class = CLASS.get_or_register(build_class)?;
        assert_eq!(class.name().to_bytes(), PROVIDER_CLASS_NAME.as_bytes());
        assert_eq!(class.superclass(), AnyClass::get(c"NEDNSProxyProvider"));
        let methods = class.instance_methods();
        for selector in [
            sel!(startProxyWithOptions:completionHandler:),
            sel!(stopProxyWithReason:completionHandler:),
            sel!(handleNewFlow:),
            sel!(handleNewUDPFlow:initialRemoteFlowEndpoint:),
        ] {
            assert!(methods.iter().any(|method| method.name() == selector));
        }
        Ok(())
    }
}

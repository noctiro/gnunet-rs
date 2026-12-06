//! Application extension ABI for the shared Apple DNS service.

use crate::{GnBytes, INVALID, OK, SETUP_ERROR, config};
use block2::RcBlock;
use gnunet_apple_dns_provider_host::controller::{
    AppExtensionCallbacks, Controller, ProviderLimits, ShutdownHandle,
};
use gnunet_apple_dns_provider_host::run_provider;
use std::{
    ffi::c_void,
    path::PathBuf,
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

#[repr(C)]
struct GnDnsProxyPaths {
    configuration: GnBytes,
    resources: GnBytes,
    binaries: GnBytes,
}

struct Paths {
    configuration: PathBuf,
    resources: PathBuf,
    binaries: PathBuf,
}

impl Paths {
    /// The caller keeps all three ranges readable during conversion.
    #[expect(unsafe_code, reason = "Copies the three borrowed C path ranges")]
    unsafe fn read(raw: &GnDnsProxyPaths) -> Option<Self> {
        // SAFETY: the caller lends the stated byte ranges for this call.
        unsafe {
            Some(Self {
                configuration: config::path(raw.configuration.text(config::MAX_PATH)?)?,
                resources: config::path(raw.resources.text(config::MAX_PATH)?)?,
                binaries: config::path(raw.binaries.text(config::MAX_PATH)?)?,
            })
        }
    }
}

struct GnDnsProxy {
    callbacks: AppExtensionCallbacks,
    shutdown: ShutdownHandle,
    worker: thread::JoinHandle<Result<(), String>>,
    stopped: Arc<AtomicBool>,
}

/// Starts one provider session and transfers one thread owner on success.
///
/// # Safety
/// Lend the original NEDNSProxyProvider and its start block, readable paths,
/// and a separate writable output. On error the block remains with the caller.
#[expect(
    unsafe_code,
    reason = "Exported C ABI borrows the provider and start block and transfers the new owner"
)]
#[unsafe(no_mangle)]
unsafe extern "C" fn gnunet_dns_proxy_start(
    paths: *const GnDnsProxyPaths,
    provider: *mut c_void,
    completion: *mut c_void,
    out: *mut *mut GnDnsProxy,
) -> i32 {
    if out.is_null() {
        return INVALID;
    }
    // SAFETY: the output is writable and distinct from borrowed input.
    unsafe { out.write(ptr::null_mut()) };
    if provider.is_null() || completion.is_null() {
        return INVALID;
    }
    // SAFETY: the caller keeps paths and their ranges readable for the call.
    let Some(paths) = (unsafe { paths.as_ref().and_then(|paths| Paths::read(paths)) }) else {
        return INVALID;
    };
    let Paths {
        configuration,
        resources,
        binaries,
    } = paths;
    let Ok((controller, callbacks)) = Controller::for_app_extension(ProviderLimits::default())
    else {
        return SETUP_ERROR;
    };
    let shutdown = controller.shutdown_handle();
    let Ok(worker) = thread::Builder::new()
        .name("gnunet-dns-provider".to_owned())
        .spawn(move || run_provider(controller, &resources, &binaries).map_err(|e| e.to_string()))
    else {
        return SETUP_ERROR;
    };
    // SAFETY: the original provider and native NSError completion block are
    // live through submission. Successful submission retains their owners.
    if unsafe { callbacks.start(provider, configuration, completion) }.is_err() {
        shutdown.request_shutdown();
        if worker.join().is_err() || !shutdown.resources_retired() {
            return START_UNAVAILABLE;
        }
        return SETUP_ERROR;
    }
    let owner = Box::new(GnDnsProxy {
        callbacks,
        shutdown,
        worker,
        stopped: Arc::new(AtomicBool::new(false)),
    });
    // SAFETY: the caller receives the one owning pointer in the original slot.
    unsafe { out.write(Box::into_raw(owner)) };
    OK
}

const START_UNAVAILABLE: i32 = 3;

/// Admits a flow only during the original live session.
///
/// # Safety
/// The handle remains live and the provider and flow come from the same
/// NetworkExtension admission callback.
#[expect(
    unsafe_code,
    reason = "Exported C ABI borrows the live owner and its original flow callback objects"
)]
#[unsafe(no_mangle)]
unsafe extern "C" fn gnunet_dns_proxy_accept(
    proxy: *const GnDnsProxy,
    provider: *mut c_void,
    flow: *mut c_void,
) -> i32 {
    // SAFETY: the caller excludes destruction during this borrow.
    let Some(proxy) = (unsafe { proxy.as_ref() }) else {
        return 0;
    };
    if provider.is_null() || flow.is_null() {
        return 0;
    }
    // SAFETY: the original SDK objects are live during the callback.
    i32::from(unsafe { proxy.callbacks.accept(provider, flow) })
}

/// Submits the original stop and records exact native retirement.
///
/// # Safety
/// Lend the live host and the provider from its original stop callback.
#[expect(
    unsafe_code,
    reason = "Exported C ABI borrows the live owner and provider for its original stop callback"
)]
#[unsafe(no_mangle)]
unsafe extern "C" fn gnunet_dns_proxy_stop(
    proxy: *const GnDnsProxy,
    provider: *mut c_void,
    reason: isize,
) -> i32 {
    // SAFETY: the caller excludes destruction during this borrow.
    let Some(proxy) = (unsafe { proxy.as_ref() }) else {
        return INVALID;
    };
    if provider.is_null() {
        return INVALID;
    }
    let stopped = Arc::clone(&proxy.stopped);
    let completion = RcBlock::new(move || stopped.store(true, Ordering::Release));
    // SAFETY: object and block use the original NetworkExtension stop ABI.
    if unsafe {
        proxy
            .callbacks
            .stop(provider, reason, RcBlock::as_ptr(&completion).cast())
    }
    .is_ok()
    {
        OK
    } else {
        proxy.shutdown.request_shutdown();
        SETUP_ERROR
    }
}

#[repr(i32)]
enum WorkerExit {
    Returned = 0,
    ServiceError = 1,
    Panicked = 2,
    Invalid = 3,
}

#[repr(C)]
struct GnDnsProxyExit {
    worker: WorkerExit,
    stop_completed: u8,
    resources_retired: u8,
    diagnostic_len: usize,
}

/// Consumes the host after failed startup or stop. The separate outcomes let
/// an embedder report service failure even when the native resources retired.
///
/// # Safety
/// Transfer one live owning pointer and, when non-null, a writable diagnostic
/// buffer of `capacity` bytes. Run off the worker and its callbacks.
#[expect(
    unsafe_code,
    reason = "Exported C ABI consumes the original owner and copies to the borrowed diagnostic buffer"
)]
#[unsafe(no_mangle)]
unsafe extern "C" fn gnunet_dns_proxy_finish(
    proxy: *mut GnDnsProxy,
    diagnostic: *mut u8,
    capacity: usize,
) -> GnDnsProxyExit {
    if proxy.is_null() {
        return GnDnsProxyExit {
            worker: WorkerExit::Invalid,
            stop_completed: 0,
            resources_retired: 0,
            diagnostic_len: 0,
        };
    }
    // SAFETY: the caller transfers its unique owner and excludes new use.
    let proxy = unsafe { Box::from_raw(proxy) };
    let mut diagnostic_len = 0;
    let worker = match proxy.worker.join() {
        Ok(Ok(())) => WorkerExit::Returned,
        Ok(Err(error)) => {
            if !diagnostic.is_null() {
                diagnostic_len = error.floor_char_boundary(capacity);
                // SAFETY: the source owns this UTF-8 prefix; the caller lends a
                // separate writable destination of at least diagnostic_len bytes.
                unsafe { ptr::copy_nonoverlapping(error.as_ptr(), diagnostic, diagnostic_len) };
            }
            WorkerExit::ServiceError
        }
        Err(_) => WorkerExit::Panicked,
    };
    GnDnsProxyExit {
        worker,
        stop_completed: proxy.stopped.load(Ordering::Acquire).into(),
        resources_retired: proxy.shutdown.resources_retired().into(),
        diagnostic_len,
    }
}

//! Retained errors shared by provider and containing-application callbacks.
use objc2::rc::Retained;
use objc2_foundation::NSError;
use std::{fmt, io};

#[link(name = "NetworkExtension", kind = "framework")]
unsafe extern "C" {
    #[cfg(feature = "provider")]
    static NEAppProxyErrorDomain: &'static objc2_foundation::NSString;
}

#[cfg(feature = "provider")]
pub(super) fn flow_error_domain() -> &'static objc2_foundation::NSString {
    // SAFETY: The framework exports this immutable NSString for the process lifetime.
    unsafe { NEAppProxyErrorDomain }
}

#[cfg(feature = "provider")]
#[repr(isize)]
enum FlowErrorCode {
    // NEAppProxyFlowError values from NEAppProxyFlow.h.
    PeerReset = 2,
    HostUnreachable = 3,
    Aborted = 5,
    Refused = 6,
    TimedOut = 7,
}

#[cfg(feature = "provider")]
pub(super) fn flow_aborted() -> Retained<NSError> {
    NSError::new(FlowErrorCode::Aborted as isize, flow_error_domain())
}

#[cfg(feature = "provider")]
pub(super) fn flow_failure(cause: &io::Error) -> Retained<NSError> {
    let domain = flow_error_domain();
    if let Some(native) = cause
        .get_ref()
        .and_then(|source| source.downcast_ref::<NativeError>())
        && &*native.0.domain() == domain
    {
        return native.0.clone();
    }
    // closeReadWithError:/closeWriteWithError: require the NEAppProxyErrorDomain.
    let code = match cause.kind() {
        io::ErrorKind::ConnectionReset => FlowErrorCode::PeerReset,
        io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => {
            FlowErrorCode::HostUnreachable
        }
        io::ErrorKind::ConnectionRefused => FlowErrorCode::Refused,
        io::ErrorKind::TimedOut => FlowErrorCode::TimedOut,
        _ => FlowErrorCode::Aborted,
    };
    NSError::new(code as isize, domain)
}

/// Original retained SDK error, including its native domain and code.
pub struct NativeError(Retained<NSError>);
impl NativeError {
    /// Native error code in its original domain.
    pub fn code(&self) -> isize {
        self.0.code()
    }
    /// Native domain; conversion allocates only when requested by the caller.
    pub fn domain(&self) -> String {
        self.0.domain().to_string()
    }
}
impl fmt::Debug for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeError")
            .field("domain", &self.0.domain())
            .field("code", &self.code())
            .finish()
    }
}
impl fmt::Display for NativeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.0.domain(), self.code())
    }
}
impl std::error::Error for NativeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.0)
    }
}

pub(super) fn error_result(error: *mut NSError) -> io::Result<()> {
    // SAFETY: Every caller is an SDK completion whose optional NSError remains
    // valid for this invocation. Retaining preserves the original cause.
    match unsafe { Retained::retain(error) } {
        Some(error) => Err(io::Error::other(NativeError(error))),
        None => Ok(()),
    }
}

#[cfg(all(test, feature = "provider"))]
mod tests {
    use super::{NativeError, flow_error_domain, flow_failure};
    use objc2::rc::Retained;
    use objc2_foundation::{NSError, ns_string};
    use std::io;

    #[test]
    fn relay_errors_keep_the_flow_error_domain_and_original_sdk_cause() {
        let domain = flow_error_domain();
        for (cause, code) in [
            (io::ErrorKind::TimedOut, 7),
            (io::ErrorKind::NetworkUnreachable, 3),
            (io::ErrorKind::ConnectionReset, 2),
            (io::ErrorKind::UnexpectedEof, 5),
        ] {
            let error = flow_failure(&cause.into());
            assert_eq!(&*error.domain(), domain);
            assert_eq!(error.code(), code);
        }
        let native = NSError::new(8, domain);
        let error = flow_failure(&io::Error::other(NativeError(native.clone())));
        assert_eq!(Retained::as_ptr(&error), Retained::as_ptr(&native));

        let foreign = NSError::new(8, ns_string!("gnunet.test.other-error-domain"));
        let error = flow_failure(&io::Error::other(NativeError(foreign)));
        assert_eq!(&*error.domain(), domain);
        assert_eq!(error.code(), 5);
    }
}

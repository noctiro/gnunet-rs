//! Operating-system cryptographic randomness without device-path assumptions.
use gnunet_types::{Entropy, Error};
use std::io;

/// Original operating-system randomness failure.
pub use getrandom::Error as ProviderError;

/// Native randomness for protocol owners that must retain the first provider failure.
#[derive(Debug)]
pub struct NativeEntropy<F = fn(ProviderError)> {
    failure: Option<ProviderError>,
    on_first_error: F,
}

impl Default for NativeEntropy {
    fn default() -> Self {
        Self::with_reporter(|_| {})
    }
}

impl<F: FnMut(ProviderError)> NativeEntropy<F> {
    /// Notify the owner on the first failure and suppress repeats until `take_error`.
    pub const fn with_reporter(on_first_error: F) -> Self {
        Self {
            failure: None,
            on_first_error,
        }
    }

    /// Take the first provider failure since the last call.
    pub fn take_error(&mut self) -> Option<ProviderError> {
        self.failure.take()
    }

    fn record_failure(&mut self, cause: ProviderError) -> Error {
        if self.failure.is_none() {
            self.failure = Some(cause);
            (self.on_first_error)(cause);
        }
        Error::Entropy
    }
}

impl<F: FnMut(ProviderError)> Entropy for NativeEntropy<F> {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        fill_native(output).map_err(|cause| self.record_failure(cause))
    }
}

/// Fill the complete caller-owned buffer from the platform CSPRNG.
///
/// # Errors
/// Retains the OS/provider error and clears all output on failure. No partial
/// random result is published; an empty buffer remains a valid request.
pub fn fill(output: &mut [u8]) -> io::Result<()> {
    fill_native(output).map_err(io::Error::other)
}

/// Fill a buffer from the OS CSPRNG, retaining the native provider error.
///
/// # Errors
/// Clears the buffer and returns the original failure if the OS cannot fill it.
pub fn fill_native(output: &mut [u8]) -> Result<(), ProviderError> {
    getrandom::fill(output).inspect_err(|_| output.fill(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn reports_first_provider_error_per_port_until_taken() {
        let reports = RefCell::new(Vec::new());
        let source = |port| {
            let reports = &reports;
            NativeEntropy::with_reporter(move |cause| reports.borrow_mut().push((port, cause)))
        };
        let mut ipc = source("IPC");
        let mut dv = source("DV");
        let first = ProviderError::UNEXPECTED;
        let second = ProviderError::UNSUPPORTED;
        assert_eq!(ipc.record_failure(first), Error::Entropy);
        assert_eq!(ipc.record_failure(second), Error::Entropy);
        assert_eq!(dv.take_error(), None);
        assert_eq!(dv.record_failure(second), Error::Entropy);
        assert_eq!(ipc.take_error(), Some(first));
        assert_eq!(ipc.record_failure(second), Error::Entropy);
        assert_eq!(dv.take_error(), Some(second));
        assert_eq!(
            &*reports.borrow(),
            &[("IPC", first), ("DV", second), ("IPC", second)]
        );
    }
}

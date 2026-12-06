//! Bounded original syscall causes and actual byte-cursor diagnostics.
use std::{fmt, io};
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Report {
    pub input_bytes: usize,
    pub input_target: usize,
    pub output_written: usize,
    pub output_total: usize,
    pub injection_bytes: usize,
    pub injection_total: usize,
    pub injected: u64,
    pub emitted: u64,
    pub stopped: Option<&'static str>,
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "input={}/{} output={}/{} TUN-write={}/{} injected={} emitted={} stop={:?}",
            self.input_bytes,
            self.input_target,
            self.output_written,
            self.output_total,
            self.injection_bytes,
            self.injection_total,
            self.injected,
            self.emitted,
            self.stopped
        )
    }
}
pub(crate) struct Cause {
    stage: &'static str,
    error: io::Error,
}

impl Cause {
    pub(crate) fn new(stage: &'static str, error: io::Error) -> Self {
        Self { stage, error }
    }

    pub(crate) fn invalid(stage: &'static str, reason: &'static str) -> Self {
        Self::new(stage, io::Error::new(io::ErrorKind::InvalidInput, reason))
    }
}

// A failed setup can record a control descriptor and the TUN. The remaining
// slots cover credential reduction, both inherited streams and signal restore.
#[derive(Default)]
pub(crate) struct Cleanup([Option<(&'static str, io::Error)>; 6]);

impl Cleanup {
    /// Retain the original cause when a later cleanup also fails.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn after<T>(
        &mut self,
        result: Result<T, Cause>,
        stage: &'static str,
        cleanup: io::Result<()>,
    ) -> Result<T, Cause> {
        let Err(error) = cleanup else {
            return result;
        };
        if result.is_ok() {
            return Err(Cause::new(stage, error));
        }
        if let Some(slot) = self.0.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((stage, error));
        }
        result
    }
}

/// Owned original failure plus bounded independent cleanup causes.
pub struct Failure {
    primary: Cause,
    cleanup: Cleanup,
    report: Report,
    code: u8,
}

impl Failure {
    pub(crate) fn new(primary: Cause, cleanup: Cleanup, report: Report, code: u8) -> Self {
        Self {
            primary,
            cleanup,
            report,
            code,
        }
    }

    /// Exit 2 denotes credential reduction failure; other refusals use 1.
    pub const fn exit_code(&self) -> u8 {
        self.code
    }
}

impl fmt::Debug for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunHelperFailure")
            .field("stage", &self.primary.stage)
            .field("cause", &self.primary.error)
            .field("cleanup", &self.cleanup.0)
            .field("report", &self.report)
            .field("code", &self.code)
            .finish()
    }
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}; actual cursors: {}",
            self.primary.stage, self.primary.error, self.report
        )?;
        for (stage, cause) in self.cleanup.0.iter().flatten() {
            write!(f, "; independent {stage}: {cause}")?;
        }
        Ok(())
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.primary.error)
    }
}
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct Protocol(gnunet_types::Error);
#[cfg(target_os = "linux")]
impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "official helper frame: {}", self.0)
    }
}
#[cfg(target_os = "linux")]
impl std::error::Error for Protocol {}
#[cfg(target_os = "linux")]
pub(crate) fn protocol(stage: &'static str, error: gnunet_types::Error) -> Cause {
    Cause::new(
        stage,
        io::Error::new(io::ErrorKind::InvalidData, Protocol(error)),
    )
}

#[cfg(test)]
mod tests {
    use super::{Cleanup, Failure, Report};
    use std::{error::Error, io};

    #[test]
    fn terminal_report_keeps_the_first_cause_and_cleanup_order() {
        let mut cleanup = Cleanup::default();
        let result = cleanup.after(
            Ok(()),
            "control socket close",
            Err(io::Error::new(io::ErrorKind::Interrupted, "control close")),
        );
        let result = cleanup.after(
            result,
            "credential drop",
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "credential reduction",
            )),
        );
        let result = cleanup.after(
            result,
            "original stdout close",
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "stdout close")),
        );
        #[expect(
            clippy::expect_used,
            reason = "A failed native close is the primary cause"
        )]
        let cause = result.expect_err("control socket close failed first");
        let failure = Failure::new(cause, cleanup, Report::default(), 2);
        assert_eq!(failure.exit_code(), 2);
        assert_eq!(
            failure
                .source()
                .and_then(|source| source.downcast_ref::<io::Error>())
                .map(io::Error::kind),
            Some(io::ErrorKind::Interrupted)
        );
        let message = failure.to_string();
        assert!(message.starts_with("control socket close: control close; actual cursors:"));
        assert!(message.ends_with(
            "; independent credential drop: credential reduction; independent original stdout close: stdout close"
        ));
    }
}

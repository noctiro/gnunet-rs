//! Optional diagnostics owned by the caller of a CADET invocation.
#[cfg(feature = "program")]
use gnunet_program_host::{policy::Level, reporting::Reporter};
use std::{fmt, task::Context};

#[derive(Clone, Default)]
pub(super) struct Reports {
    #[cfg(feature = "program")]
    reporter: Option<Reporter>,
}

impl Reports {
    #[cfg(feature = "program")]
    pub(super) fn process(reporter: Reporter) -> Self {
        Self {
            reporter: Some(reporter),
        }
    }

    pub(super) fn register(&self, cx: &Context<'_>) {
        #[cfg(feature = "program")]
        if let Some(reporter) = &self.reporter {
            reporter.register(cx);
        }
        #[cfg(not(feature = "program"))]
        let _ = (self, cx);
    }

    pub(super) fn failed(&self) -> bool {
        #[cfg(feature = "program")]
        return self.reporter.as_ref().is_some_and(Reporter::failed);
        #[cfg(not(feature = "program"))]
        {
            let _ = self;
            false
        }
    }

    pub(super) fn configured(&self) -> bool {
        #[cfg(feature = "program")]
        return self.reporter.is_some();
        #[cfg(not(feature = "program"))]
        {
            let _ = self;
            false
        }
    }

    #[track_caller]
    pub(super) fn info(&self, site: &'static str, args: fmt::Arguments<'_>) {
        #[cfg(feature = "program")]
        if let Some(reporter) = &self.reporter {
            reporter.message(Level::INFO, site, args);
        }
        #[cfg(not(feature = "program"))]
        let _ = (self, site, args);
    }

    #[track_caller]
    pub(super) fn warning(&self, site: &'static str, args: fmt::Arguments<'_>) {
        #[cfg(feature = "program")]
        if let Some(reporter) = &self.reporter {
            reporter.message(Level::WARNING, site, args);
        }
        #[cfg(not(feature = "program"))]
        let _ = (self, site, args);
    }

    #[track_caller]
    pub(super) fn debug(&self, site: &'static str, args: fmt::Arguments<'_>) {
        #[cfg(feature = "program")]
        if let Some(reporter) = &self.reporter {
            reporter.message(Level::DEBUG, site, args);
        }
        #[cfg(not(feature = "program"))]
        let _ = (self, site, args);
    }
}

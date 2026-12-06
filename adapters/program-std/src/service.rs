//! Pinned SERVICE command options over the existing GETOPT and logging owners.
//! Configuration selection is shared. The optional native service driver owns
//! process startup; embedded callers can instead compose those boundaries.
#[cfg(feature = "service-ready")]
mod acknowledgement;
#[cfg(feature = "service-runtime")]
pub mod native;
#[cfg(all(windows, feature = "service-ready"))]
mod startup_failure;
use crate::{
    getopt::Options,
    helpers::{self, Filename, Target},
    logging::{Logger, Stamp},
    policy::{CallSite, Level},
    program::{Environment, Failure, PreparationIo},
    shared_clock::SharedClock,
};
#[cfg(feature = "service-ready")]
pub use acknowledgement::acknowledge_ready;
use gnunet_config::{Configuration, Environment as _, ProcessEnvironment, ProjectData};
#[cfg(all(windows, feature = "service-ready"))]
pub use startup_failure::{finish_startup, notify_startup_failure};
use std::{
    ffi::OsString,
    fmt,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Successfully parsed actual options. No service, file configuration, listener
/// or runtime is opened by this value. A daemon request is never silently run
/// in the foreground; the caller must provide the real mode or reject it.
pub struct Selected {
    config: Option<PathBuf>,
    daemonize: bool,
}
impl Selected {
    /// Explicit -c/--config, expanded by the same standard filename callback.
    /// None retains SERVICE's optional-default-file then load(None) selection.
    pub fn configuration(&self) -> Option<&Path> {
        self.config.as_deref()
    }
    /// Actual -d/--daemonize request, not a detach or readiness receipt.
    pub const fn daemonize_requested(&self) -> bool {
        self.daemonize
    }
}
/// Terminal help/version/parser result is distinct from permission to start.
pub enum Preparation {
    /// Actual parsed configuration/logging selection, ready for caller startup.
    Ready(Selected),
    /// Parser diagnostics already emitted. True is help/version, false failure.
    Stopped {
        /// Help/version completed successfully rather than a parser failure.
        successful: bool,
    },
}

/// SERVICE configuration discovery or loading failed before startup.
#[derive(Debug)]
pub struct LoadConfigurationError {
    entrypoint: Option<PathBuf>,
    cause: gnunet_config::Error,
}

impl fmt::Display for LoadConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not load service configuration")?;
        if let Some(path) = &self.entrypoint {
            write!(f, " `{}`", path.display())?;
        }
        write!(f, ": {}", self.cause)
    }
}

impl std::error::Error for LoadConfigurationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// Load installed defaults followed by the explicit SERVICE file or optional
/// XDG/user entrypoint. SERVICE does not search PROGRAM's `/etc` paths.
/// Load before applying the configured identity.
pub fn load_configuration(
    project: Arc<ProjectData>,
    selected: Option<&Path>,
) -> Result<Configuration, LoadConfigurationError> {
    let failure = |entrypoint: Option<&Path>, cause| LoadConfigurationError {
        entrypoint: entrypoint.map(Path::to_path_buf),
        cause,
    };
    let mut config = Configuration::create(project, Default::default())
        .map_err(|cause| failure(selected, cause))?;
    let default_path;
    let path = match selected {
        Some(path) => {
            let metadata = std::fs::metadata(path).map_err(|error| {
                failure(
                    Some(path),
                    gnunet_config::Error::Io {
                        path: path.into(),
                        error,
                    },
                )
            })?;
            if !metadata.is_file() {
                return Err(failure(Some(path), gnunet_config::Error::InvalidInput));
            }
            Some(path)
        }
        None => {
            let project = config.project_data();
            let raw = match ProcessEnvironment.variable(b"XDG_CONFIG_HOME") {
                Some(mut base) => {
                    base.push(b'/');
                    base.extend_from_slice(&project.config_file);
                    base
                }
                None => project.user_config_file.clone(),
            };
            match config.expand_filename(&raw, &ProcessEnvironment) {
                Ok(path) => {
                    default_path = path;
                    default_path.is_file().then_some(default_path.as_path())
                }
                // An unexpandable home candidate is absent. SERVICE still loads
                // its installed defaults, without trying PROGRAM's /etc files.
                Err(gnunet_config::Error::Missing) => None,
                Err(cause) => return Err(failure(None, cause)),
            }
        }
    };
    config.load(path).map_err(|cause| failure(path, cause))?;
    Ok(config)
}

/// Exact active SERVICE option table: c,d,h,L,l,v. In particular -v is version;
/// SERVICE does not register the separately available -V/--verbose helper.
/// GNUNET_ARGS is a PROGRAM wrapper feature and is not appended by SERVICE.
pub fn prepare(
    service: &[u8],
    project: &ProjectData,
    arguments: impl IntoIterator<Item = OsString>,
    environment: &Environment,
    mut io: PreparationIo<'_, '_, impl Write, impl Write>,
) -> Result<Preparation, Failure> {
    io.bind_clock();
    io.logger.bind_installed_translations(project)?;
    let config = Target::new(Filename {
        path: None,
        error: None,
    });
    let logfile = Target::new(Filename {
        path: None,
        error: None,
    });
    let loglevel = Target::new(None);
    let daemonize = Target::new(0);
    let mut options = Options::new();
    options.add(helpers::cfgfile(config.clone()));
    options.add(helpers::flag(
        b'd',
        b"daemonize",
        b"do daemonize (detach from terminal)",
        daemonize.clone(),
    ));
    options.add(helpers::help(project, None));
    options.add(helpers::loglevel(loglevel.clone()));
    options.add(helpers::logfile(logfile.clone()));
    options.add(helpers::version(&project.version));
    let translations = io.logger.translations();
    let mut parsed = io
        .observe(|observer| {
            Ok::<_, std::convert::Infallible>(options.run_translated_observed(
                service,
                arguments,
                environment.posixly_correct,
                translations,
                Some(observer),
            ))
        })?
        .unwrap_or_else(|never| match never {});
    io.emit_options(&mut parsed.output)?;
    if parsed.code <= 0 {
        return Ok(Preparation::Stopped {
            successful: parsed.code == 0,
        });
    }
    let loglevel = loglevel.get()?;
    let logfile = logfile.get()?;
    io.logger.setup_routed(
        service,
        loglevel.as_deref(),
        logfile
            .path
            .as_deref()
            .map(|p| gnunet_native::os_bytes::encode(p.as_os_str()))
            .as_deref(),
        &environment.logging,
        &Stamp::setup_now()?,
        &mut io.stderr,
    )?;
    Ok(Preparation::Ready(Selected {
        config: config.get()?.path,
        daemonize: daemonize.get()? != 0,
    }))
}

/// Emit an actual entry-point diagnostic through the selected policy and owned
/// destination. Formatting/time/file rotation occur only after level admission.
/// This does not replace process fd2 or install a global/background logger.
#[track_caller]
pub fn diagnostic(
    logger: &mut Logger<'_>,
    clock: &SharedClock,
    site: &'static str,
    level: Level,
    message: fmt::Arguments<'_>,
) -> io::Result<()> {
    let caller = std::panic::Location::caller();
    diagnostic_body(logger, clock, site, level, caller, || {
        Ok(format!("{message}\n").into_bytes())
    })
}

pub(crate) fn diagnostic_body(
    logger: &mut Logger<'_>,
    clock: &SharedClock,
    site: &'static str,
    level: Level,
    caller: &std::panic::Location<'_>,
    message: impl FnOnce() -> io::Result<Vec<u8>>,
) -> io::Result<()> {
    let line = i32::try_from(caller.line()).map_err(io::Error::other)?;
    logger.source_lazy(
        site,
        level,
        CallSite {
            component: None,
            file: caller.file().as_bytes(),
            function: site.as_bytes(),
            line,
        },
        message,
        || Stamp::now(clock.offset().map_err(io::Error::other)?),
        &mut io::stderr().lock(),
    )
}

/// Original service failure plus an independent failed diagnostic. Display
/// retains both facts; a logging failure never replaces the original error.
#[derive(Debug)]
pub struct DiagnosticFailure {
    original: Box<dyn std::error::Error>,
    diagnostic: io::Error,
}
impl fmt::Display for DiagnosticFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}; independent logging failure: {}",
            self.original, self.diagnostic
        )
    }
}
impl std::error::Error for DiagnosticFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.original.as_ref())
    }
}
/// Retain a real diagnostic error independently when original service work also
/// failed. No success or cleanup receipt is manufactured by this combination.
pub fn retain_diagnostic<T>(
    original: Result<T, Box<dyn std::error::Error>>,
    diagnostic: Option<io::Error>,
) -> Result<T, Box<dyn std::error::Error>> {
    match (original, diagnostic) {
        (result, None) => result,
        (Ok(_), Some(error)) => Err(Box::new(error)),
        (Err(original), Some(diagnostic)) => Err(Box::new(DiagnosticFailure {
            original,
            diagnostic,
        })),
    }
}

#[cfg(all(windows, feature = "service-runtime"))]
pub use gnunet_windows_service_supervisor::{DetachCause, DetachFailure, detach};

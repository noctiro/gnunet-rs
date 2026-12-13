//! Standalone UDP process preparation, signals and privilege setup.
use crate::{Cause, early, identity};
use gnunet_program_host::{foreground, policy::Level, reporting::Reporter};
use gnunet_udp_communicator_runtime::{Bound, Diagnostics, Severity, Stop};
use std::{
    error::Error,
    io::{self, Write},
    process::ExitCode,
    task::{Context, Poll},
};

struct ProgramStop(foreground::Stop);

impl Stop for ProgramStop {
    fn stopped(&self) -> bool {
        self.0.stopped()
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.poll(cx).map_err(io::Error::other)
    }
}

struct ProgramDiagnostics(Reporter);

impl Diagnostics for ProgramDiagnostics {
    fn failed(&self) -> bool {
        self.0.failed()
    }

    #[track_caller]
    fn message(&self, severity: Severity, site: &'static str, args: std::fmt::Arguments<'_>) {
        let level = match severity {
            Severity::Debug => Level::DEBUG,
            Severity::Info => Level::INFO,
            Severity::Warning => Level::WARNING,
        };
        self.0.message(level, site, args);
    }
}

#[derive(Debug)]
struct ProgramFailure {
    original: Option<Cause>,
    logging: Option<io::Error>,
}
impl std::fmt::Display for ProgramFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UDP PROGRAM: {self:?}")
    }
}
impl Error for ProgramFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.logging.as_ref().map(|error| error as _))
    }
}
pub(super) fn main() -> ExitCode {
    match execute() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            let _diagnostic = writeln!(io::stderr().lock(), "gnunet-communicator-udp: {error}");
            ExitCode::FAILURE
        }
    }
}
fn execute() -> Result<u8, Cause> {
    use gnunet_program_host::{
        getopt::Options,
        logging::Logger,
        program::{self, Defaults, Invocation, Preparation},
        shared_clock::SharedClock,
    };
    use std::{cell::Cell, rc::Rc, sync::Arc};
    let early = early::capture()?;
    let clock = SharedClock::native(128)?;
    let config = gnunet_config::Configuration::create(
        Arc::new(gnunet_config::ProjectData::default()),
        Default::default(),
    )?;
    let mut logger = Logger::new(b"gnunet-communicator-udp", std::process::id(), false)?;
    let prepared = program::prepare_installed(config, Invocation {
        binary_name:b"gnunet-communicator-udp",
        help:Some(b"GNUnet UDP communicator. Standard -c/-L/-l/-h/-v apply. Reads communicator-udp BINDTO/BINDTO6, DISABLE_V6, DISABLE_BROADCAST, REKEY_INTERVAL and REKEY_MAX_BYTES. Existing peer.PRIVATE_KEY must match verified PILS; no key is created. Rust resource limits and independent replay directory are selected in communicator-udp-rust."),
        select_default_filename:true, defaults:Defaults::Native,
    }, Options::new(), std::env::args_os(), &program::Environment::capture(), program::PreparationIo::stdio(&mut logger, &clock));
    let reporter = Reporter::new(logger, clock.clone());
    let result = (|| -> Result<u8, Cause> {
        let prepared = match prepared? {
            Preparation::Ready(p) => *p,
            Preparation::Stopped(s)
                if s.code == 0 && matches!(s.reason, program::StoppedReason::Options) =>
            {
                return Ok(0);
            }
            Preparation::Stopped(s) => return Err(format!("UDP PROGRAM preparation: {s:?}").into()),
        };
        if !prepared.main().arguments.is_empty() {
            return Err("UDP communicator accepts no positional arguments".into());
        }
        clock.testing_skew(prepared.main().config)?;
        #[cfg(unix)]
        if let Some(notice) = early.notice {
            reporter.warning("udp.parent.notice", format_args!("{notice:?}"));
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let stop = Rc::new(Cell::new(false));
                let mut control = ProgramStop(foreground::Stop::new(
                    early.parent,
                    Rc::clone(&stop),
                    reporter.clone(),
                )?);
                let diagnostics = ProgramDiagnostics(reporter.clone());
                let bound = Bound::configured(prepared.main().config, &diagnostics)?;
                if let Poll::Ready(result) =
                    std::future::poll_fn(|cx| Poll::Ready(control.poll(cx))).await
                {
                    result?;
                    return Ok(0);
                }
                // Finish identity setup after binds, before workers/private state.
                identity::apply(prepared.main().config)?;
                let (mut context, foreground) = bound.attach(Arc::new(clock.clone()))?;
                foreground::run(
                    prepared,
                    &mut context,
                    clock.clone(),
                    stop,
                    foreground.drive(control, diagnostics),
                )
                .await
                .map(|report| report.code())
            })
    })();
    if let Err(error) = &result {
        reporter.warning("udp.program.failed", format_args!("{error}"));
    }
    match (result, reporter.take_error()) {
        (Ok(code), None) => Ok(code),
        (original, logging) => Err(Box::new(ProgramFailure {
            original: original.err(),
            logging,
        })),
    }
}

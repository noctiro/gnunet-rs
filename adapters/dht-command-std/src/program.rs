//! Installed PROGRAM preparation, common CLI options and foreground ownership.
use crate::{Cause, Command, Options, Settings, Startup, run};
use gnunet_service_startup::ClientStartup;
use std::{
    error::Error,
    io::{self, Write},
    process::ExitCode,
};

#[derive(Debug)]
struct ProgramFailure {
    original: Option<Cause>,
    logging: Option<io::Error>,
}
impl std::fmt::Display for ProgramFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DHT PROGRAM: {self:?}")
    }
}
impl Error for ProgramFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.logging.as_ref().map(|e| e as _))
    }
}
/// Selects the installed PROGRAM name, help and default timeout.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Program {
    /// Stream results for one key.
    Get,
    /// Write one block.
    Put,
    /// Observe service activity.
    Monitor,
    /// Obtain or offer a public HELLO.
    Hello,
}
impl Program {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Get => b"gnunet-dht-get",
            Self::Put => b"gnunet-dht-put",
            Self::Monitor => b"gnunet-dht-monitor",
            Self::Hello => b"gnunet-dht-hello",
        }
    }
}
/// Remaining positional arguments, diagnostics level and loaded configuration.
pub(super) struct Arguments<'a> {
    /// Byte-preserving positional arguments after GETOPT.
    pub remaining: &'a [Vec<u8>],
    /// True if the user requested verbose diagnostics.
    pub verbose: bool,
    /// Installed configuration used for this invocation.
    pub config: &'a gnunet_config::Configuration,
}

struct CommonOptions {
    timeout: gnunet_program_host::helpers::Target<u64>,
    verbose: gnunet_program_host::helpers::Target<u32>,
}

impl CommonOptions {
    fn register(mode: Program, options: &mut Options<'static>) -> Self {
        use gnunet_program_host::helpers::{self, Target};
        let (default_timeout, timeout_help): (_, &[u8]) = match mode {
            Program::Get | Program::Monitor => (60_000_000, b"Total wait, default 60 s"),
            Program::Put | Program::Hello => (u64::MAX, b"Total wait, default forever"),
        };
        let fields = Self {
            timeout: Target::new(default_timeout),
            verbose: Target::new(0),
        };
        options.add(helpers::relative_time(
            b'T',
            b"timeout",
            b"TIMEOUT",
            timeout_help,
            fields.timeout.clone(),
        ));
        options.add(helpers::verbose(fields.verbose.clone()));
        fields
    }
}

impl Program {
    fn help(self) -> &'static [u8] {
        match self {
            Self::Get => b"Look up a key and print each DHT result. -R -V also checks the recorded route against the configured initial peer identity.",
            Self::Put => b"Store nonempty data under a DHT key. Success records the complete local IPC write; the DHT service does not acknowledge replication or durability.",
            Self::Monitor => b"Monitor GET, PUT and RESULT messages with optional key and block-type filters.",
            Self::Hello => b"Print the public DHT HELLO URL, or offer one positional URL for bootstrapping.",
        }
    }

    /// Register standard options, validate one request, and drive its original client.
    pub(super) fn run(
        self,
        startup: Startup,
        options: Options<'static>,
        prepare: impl FnOnce(Arguments<'_>) -> Result<Command, Cause>,
    ) -> ExitCode {
        match startup
            .map_err(Cause::from)
            .and_then(|startup| execute(startup, self, options, prepare))
        {
            Ok(code) => ExitCode::from(code),
            Err(error) => {
                let _diagnostic = writeln!(
                    io::stderr().lock(),
                    "{}: {error}",
                    String::from_utf8_lossy(self.name())
                );
                ExitCode::FAILURE
            }
        }
    }
}
fn execute(
    startup: ClientStartup,
    mode: Program,
    mut options: Options<'static>,
    prepare: impl FnOnce(Arguments<'_>) -> Result<Command, Cause>,
) -> Result<u8, Cause> {
    use gnunet_program_host::{
        foreground,
        logging::Logger,
        program::{self, Defaults, Invocation, Preparation},
        reporting::Reporter,
        shared_clock::SharedClock,
    };
    use std::{cell::Cell, rc::Rc, sync::Arc};
    let clock = SharedClock::native(64)?;
    let config = gnunet_config::Configuration::create(
        Arc::new(gnunet_config::ProjectData::default()),
        Default::default(),
    )?;
    let mut logger = Logger::new(mode.name(), std::process::id(), false)?;
    let common = CommonOptions::register(mode, &mut options);
    let preparation = program::prepare_installed(
        config,
        Invocation {
            binary_name: mode.name(),
            help: Some(mode.help()),
            select_default_filename: true,
            defaults: Defaults::Native,
        },
        options,
        std::env::args_os(),
        &program::Environment::capture(),
        program::PreparationIo::stdio(&mut logger, &clock),
    );
    let reporter = Reporter::new(logger, clock.clone());
    let result = (|| -> Result<u8, Cause> {
        #[cfg(unix)]
        if let Some(notice) = startup.notice {
            reporter.debug("dht.parent.notice", format_args!("{notice:?}"));
        }
        let prepared = match preparation? {
            Preparation::Ready(value) => *value,
            Preparation::Stopped(value)
                if value.code == 0 && matches!(value.reason, program::StoppedReason::Options) =>
            {
                return Ok(0);
            }
            Preparation::Stopped(value) => {
                return Err(format!(
                    "DHT PROGRAM preparation: {:?}, code {}",
                    value.reason, value.code
                )
                .into());
            }
        };
        let verbose = common.verbose.get()? != 0;
        let command = prepare(Arguments {
            remaining: prepared.main().arguments,
            verbose,
            config: prepared.main().config,
        })?;
        let settings = Settings {
            command,
            timeout: common.timeout.get()?,
            verbose,
        };
        let live =
            gnunet_dht_client_host::LiveConfiguration::new(prepared.main().config.duplicate()?);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            use gnunet_service_runtime::clock::RuntimeClock;
            let actual: Arc<dyn RuntimeClock> = Arc::new(clock.clone());
            let (mut context, resolver) = gnunet_resolver_broker::broker::<8, 64>(
                live.clone(),
                Default::default(),
                gnunet_resolver_broker::native_profile()?,
                actual.clone(),
            )?;
            let endpoint = gnunet_dht_client_host::EndpointSource::live(
                live,
                b"dht",
                context.resolution_context(),
            );
            let stop = Rc::new(Cell::new(false));
            let product = run::run(run::Inputs {
                settings,
                endpoint,
                resolver,
                clock: actual,
                reporter: reporter.clone(),
                stop: stop.clone(),
                parent: startup.parent,
            });
            foreground::run(prepared, &mut context, clock.clone(), stop, product)
                .await
                .map(|report| report.code)
        })
    })();
    if let Err(error) = &result {
        reporter.warning("dht.command.failed", format_args!("{error}"));
    }
    match (result, reporter.take_error()) {
        (Ok(code), None) => Ok(code),
        (original, logging) => Err(Box::new(ProgramFailure {
            original: original.err(),
            logging,
        })),
    }
}

#[cfg(all(test, feature = "query"))]
mod tests;

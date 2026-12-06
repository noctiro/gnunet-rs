//! Actual PROGRAM configuration/options and one explicitly owned runtime task.
use crate::{
    Tool,
    lifecycle::{Cleanup, OutputAbandoned, Resolver},
};
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_pils::Profile;
use gnunet_program_host::{
    getopt::Options,
    helpers::{self, Filename, Target},
    logging::Logger,
    program::{self, Defaults, Invocation, Preparation, Prepared},
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_service_startup::{ClientStartup, StopSignals};
use std::{
    cell::RefCell,
    error::Error,
    io::{self, Write},
    process::ExitCode,
    rc::Rc,
    sync::Arc,
    time::Duration,
};
mod options;
mod session;
type Failure = Box<dyn Error>;
fn diagnostic(reports: &Reporter, args: std::fmt::Arguments<'_>) {
    reports.debug("peer.cli.activity", args);
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Pils(PilsAction),
    #[cfg(feature = "hello")]
    Import,
    #[cfg(feature = "hello")]
    Dump,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PilsAction {
    Identity {
        once: bool,
    },
    #[cfg(feature = "hello")]
    Export {
        binary: bool,
        expiry: Option<u64>,
    },
}
struct Settings {
    action: Action,
    duration: Option<Duration>,
    profile: Profile,
    socket: Option<std::path::PathBuf>,
    slice: usize,
}
fn operation_duration(raw: Option<&[u8]>) -> Result<Option<Duration>, Failure> {
    raw.map(|bytes| {
        let millis = str::from_utf8(bytes)?.parse::<u32>()?;
        if !(1..=86_400_000).contains(&millis) {
            return Err("--duration-ms must be between 1 and 86400000".into());
        }
        Ok(Duration::from_millis(millis.into()))
    })
    .transpose()
}
fn filename(target: Target<Filename>) -> Result<Option<std::path::PathBuf>, Failure> {
    let result = target.get()?;
    if let Some(error) = result.error {
        return Err(format!("public endpoint filename expansion: {error}").into());
    }
    Ok(result.path)
}
fn selected_profile(
    config: &gnunet_config::Configuration,
    explicit: Option<&[u8]>,
) -> Result<Profile, gnunet_types::Error> {
    // An explicit public endpoint may belong to another node/build profile.
    // Without that override, use the same node choice as its normal services.
    match explicit {
        Some(label) => Profile::from_label(label),
        None => Profile::configured(config.get(b"PILS", b"PROFILE"), None),
    }
}
/// Run HELLO or PILS with the original fresh-process client startup.
/// Selected configuration, diagnostics and native resources remain owned until
/// operation retirement. Failures handled by the selected Logger return a
/// failure exit code; errors before diagnostic selection remain in the Result.
pub fn run(tool: Tool, startup: ClientStartup) -> Result<ExitCode, Failure> {
    let duration = Target::new(None);
    let profile = Target::new(None);
    let slice = Target::new(65535u32);
    let pils_socket = Target::new(Filename {
        path: None,
        error: None,
    });
    let mut options = Options::new();
    let command = options::Command::register(tool, &mut options);
    options.add(helpers::string(
        0,
        b"duration-ms",
        b"MS",
        b"stop after this many milliseconds (default: no time limit)",
        duration.clone(),
    ));
    options.add(helpers::uint(
        0,
        b"io-slice-bytes",
        b"BYTES",
        b"actual native MQ syscall byte slice",
        slice.clone(),
    ));
    options.add(helpers::string(
        0,
        b"profile",
        b"PROFILE",
        b"override node PILS PROFILE for this public endpoint: reference029 or deterministic",
        profile.clone(),
    ));
    options.add(helpers::filename(
        0,
        b"pils-socket",
        b"PATH",
        b"explicit actual public PILS endpoint",
        pils_socket.clone(),
    ));
    let config = gnunet_config::Configuration::create(
        Arc::new(gnunet_config::ProjectData::default()),
        Default::default(),
    )?;
    let clock = SharedClock::native(16)?;
    let (name, help) = match tool {
        Tool::Pils => (
            b"gnunet-pils".as_slice(),
            b"Print the local peer identity and monitor updates until stopped.".as_slice(),
        ),
        #[cfg(feature = "hello")]
        Tool::Hello => (
            b"gnunet-hello".as_slice(),
            b"Export, import or list peer HELLO announcements.".as_slice(),
        ),
    };
    let mut logger = Logger::new(name, std::process::id(), false)?;
    let prepared = program::prepare_installed(
        config,
        Invocation {
            binary_name: name,
            help: Some(help),
            select_default_filename: true,
            defaults: Defaults::Native,
        },
        options,
        std::env::args_os(),
        &program::Environment::capture(),
        program::PreparationIo::stdio(&mut logger, &clock),
    );
    let reports = Reporter::new(logger, clock.clone());
    #[cfg(unix)]
    if let Some(notice) = startup.notice {
        reports.warning(
            "peer.cli.parent",
            format_args!("Original parent-control declaration: {notice:?}"),
        );
    }
    let outcome = (|| -> Result<ExitCode, Failure> {
        let prepared = match prepared? {
            Preparation::Ready(p) => *p,
            Preparation::Stopped(stopped) => {
                io::stdout().flush()?;
                return Ok(if stopped.code == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
        };
        if !prepared.main().arguments.is_empty() {
            return Err("public peer tools accept no positional arguments".into());
        }
        let (action, socket) = command.select(pils_socket)?;
        let profile = selected_profile(prepared.main().config, profile.get()?.as_deref())?;
        let duration = operation_duration(duration.get()?.as_deref())?;
        let slice = slice.get()?;
        if !(1..=65535).contains(&slice) {
            return Err("--io-slice-bytes must be between 1 and 65535".into());
        }
        let settings = Settings {
            action,
            duration,
            profile,
            socket,
            slice: slice as usize,
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(scheduled(
                prepared,
                clock,
                settings,
                startup,
                reports.clone(),
            ))?;
        Ok(ExitCode::SUCCESS)
    })();
    if let Err(error) = &outcome {
        reports.message(
            gnunet_program_host::policy::Level::ERROR,
            "peer.cli.failure",
            format_args!("{error}"),
        );
    }
    Ok(
        gnunet_program_host::service::retain_diagnostic(outcome, reports.take_error())
            .unwrap_or(ExitCode::FAILURE),
    )
}
#[derive(Debug, Default)]
struct Failures {
    program: Option<Failure>,
    task: Option<Failure>,
    client: Option<Failure>,
    resolver: Option<Failure>,
    flush: Option<io::Error>,
    output: Option<OutputAbandoned>,
}
impl std::fmt::Display for Failures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "public peer program failures program={:?} task={:?} client-cleanup={:?} resolver-cleanup={:?} independent-stdio-flush={:?} unflushed-output={:?}",
            self.program, self.task, self.client, self.resolver, self.flush, self.output
        )
    }
}
impl Error for Failures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.program
            .as_deref()
            .or(self.task.as_deref())
            .or(self.client.as_deref())
            .or(self.resolver.as_deref())
            .or_else(|| self.flush.as_ref().map(|e| e as &dyn Error))
            .or_else(|| self.output.as_ref().map(|e| e as &dyn Error))
    }
}
impl Failures {
    fn finish(self) -> Result<(), Failure> {
        if self.program.is_none()
            && self.task.is_none()
            && self.client.is_none()
            && self.resolver.is_none()
            && self.flush.is_none()
            && self.output.is_none()
        {
            Ok(())
        } else {
            Err(Box::new(self))
        }
    }
}
async fn scheduled(
    prepared: Prepared,
    clock: SharedClock,
    mut settings: Settings,
    startup: ClientStartup,
    reports: Reporter,
) -> Result<(), Failure> {
    if reports.failed() {
        return Err("selected public-peer Logger failed".into());
    }
    let signals = StopSignals::for_client(startup.parent)?;
    let cleanup = Cleanup::default();
    let config = prepared.main().config.duplicate()?;
    let runtime_clock: Arc<dyn RuntimeClock> = Arc::new(clock.clone());
    let live = LiveConfiguration::new(config);
    let (mut context, resolver) = gnunet_resolver_broker::broker::<8, 256>(
        live.clone(),
        Default::default(),
        gnunet_resolver_broker::native_profile()?,
        runtime_clock.clone(),
    )?;
    let resolver = Resolver::new(resolver, reports.clone(), cleanup.clone());
    let service = match settings.action {
        Action::Pils(_) => b"pils".as_slice(),
        #[cfg(feature = "hello")]
        Action::Import | Action::Dump => b"peerstore".as_slice(),
    };
    let source = match settings.socket.take() {
        Some(path) => EndpointSource::unix_with_clock(path, runtime_clock.clone()),
        None => EndpointSource::live(live, service, context.resolution_context()),
    }
    .fixed_endpoint()?;
    let result = Rc::new(RefCell::new(None));
    let receiving = Rc::clone(&result);
    let task_cleanup = cleanup.clone();
    let program = prepared
        .run_scheduled(&mut context, clock, 1, move |_main, scope| {
            let destination = Rc::clone(&receiving);
            let stopping = scope.clone();
            if let Err(error) = scope.spawn(async move {
                *destination.borrow_mut() = Some(
                    session::run(
                        source,
                        resolver,
                        runtime_clock,
                        settings,
                        signals,
                        task_cleanup,
                    )
                    .await,
                );
                if let Err(error) = stopping.shutdown() {
                    let previous = destination.borrow_mut().take().and_then(Result::err);
                    *destination.borrow_mut() = Some(
                        Failures {
                            program: Some(Box::new(error)),
                            task: previous,
                            ..Default::default()
                        }
                        .finish(),
                    );
                }
            }) {
                *receiving.borrow_mut() = Some(Err(Box::new(error) as Failure));
                if let Err(error) = scope.shutdown() {
                    let previous = receiving.borrow_mut().take().and_then(Result::err);
                    *receiving.borrow_mut() = Some(
                        Failures {
                            program: Some(Box::new(error)),
                            task: previous,
                            ..Default::default()
                        }
                        .finish(),
                    );
                }
            }
        })
        .await;
    let task = result
        .borrow_mut()
        .take()
        .unwrap_or_else(|| Err("PROGRAM ended without public peer task result".into()))
        .err();
    let program = match program {
        Ok(1) => None,
        Ok(code) => Some(format!("PROGRAM returned source code{code}").into()),
        Err(error) => Some(Box::new(error) as Failure),
    };
    let deferred = cleanup.take();
    Failures {
        program,
        task,
        client: deferred.client,
        resolver: deferred.resolver,
        output: deferred.output,
        ..Default::default()
    }
    .finish()
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    #[test]
    fn node_choice_is_inherited_unless_endpoint_profile_is_explicit() -> Result<(), Failure> {
        let mut config = gnunet_config::Configuration::default();
        assert_eq!(selected_profile(&config, None)?, Profile::Reference029);
        config.set_value(b"PILS", b"PROFILE", Some(b"deterministic"))?;
        assert_eq!(
            selected_profile(&config, None)?,
            Profile::ReferenceDeterministic
        );
        assert_eq!(
            selected_profile(&config, Some(b"reference-0.29.1"))?,
            Profile::Reference029
        );
        assert_eq!(
            selected_profile(&config, Some(b"unrecognized")),
            Err(gnunet_types::Error::InvalidInput)
        );
        config.set_value(b"PILS", b"PROFILE", Some(b"unrecognized"))?;
        assert_eq!(
            selected_profile(&config, None),
            Err(gnunet_types::Error::InvalidInput)
        );
        assert_eq!(
            selected_profile(&config, Some(b"deterministic"))?,
            Profile::ReferenceDeterministic
        );
        Ok(())
    }
}

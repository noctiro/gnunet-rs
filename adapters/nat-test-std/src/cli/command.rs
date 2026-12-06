//! Select work from official command-line options before opening a service or socket.
use super::{Execution, Failure, scheduled};
use crate::PortProtocol;
use gnunet_config::{Configuration, ProjectData};
use gnunet_program_host::{
    getopt::Options,
    helpers::{self, Target},
    logging::Logger,
    program::{self, Defaults, Invocation, Preparation},
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_service_startup::ClientStartup;
use std::{path::Path, process::ExitCode, sync::Arc};

/// Each installed command registers its own flags and runs only the action they produce.
pub(super) trait Command: Sized + 'static {
    const NAME: &'static [u8];
    const HELP: &'static [u8];
    type Action: 'static;

    fn register(options: &mut Options<'static>) -> Self;
    fn select(
        self,
        protocol: Result<Option<PortProtocol>, &'static str>,
        section: Option<Vec<u8>>,
        filename: Option<&Path>,
    ) -> Result<Option<Self::Action>, Failure>;
    async fn execute(action: Self::Action, ctx: Execution<'_>) -> Result<(), Failure>;
}

fn select_protocol(tcp: bool, udp: bool) -> Result<Option<PortProtocol>, &'static str> {
    match (tcp, udp) {
        (true, false) => Ok(Some(PortProtocol::Tcp)),
        (false, true) => Ok(Some(PortProtocol::Udp)),
        (false, false) => Ok(None),
        (true, true) => Err("TCP and UDP are mutually exclusive"),
    }
}

pub(super) fn flag(
    options: &mut Options<'static>,
    short: u8,
    name: &'static [u8],
    help: &'static [u8],
) -> Target<i32> {
    let target = Target::new(0);
    options.add(helpers::flag(short, name, help, target.clone()));
    target
}

pub(super) fn string(
    options: &mut Options<'static>,
    short: u8,
    name: &'static [u8],
    argument: &'static [u8],
    help: &'static [u8],
) -> Target<Option<Vec<u8>>> {
    let target = Target::new(None);
    options.add(helpers::string(short, name, argument, help, target.clone()));
    target
}

/// Run an installed command using the captured native parent and standard PROGRAM options.
pub(super) fn run<C: Command>(startup: ClientStartup) -> Result<ExitCode, Failure> {
    let clock = SharedClock::native(4096)?;
    let config = Configuration::create(Arc::new(ProjectData::default()), Default::default())?;
    let mut table = Options::new();
    let tcp = flag(&mut table, b't', b"tcp", b"use TCP");
    let udp = flag(&mut table, b'u', b"udp", b"use UDP");
    let section = string(
        &mut table,
        b'S',
        b"section",
        b"NAME",
        b"adapter configuration section",
    );
    let flags = C::register(&mut table);
    let mut logger = Logger::new(C::NAME, std::process::id(), false)?;
    let prepared = match program::prepare_installed(
        config,
        Invocation {
            binary_name: C::NAME,
            help: Some(C::HELP),
            select_default_filename: true,
            defaults: Defaults::Native,
        },
        table,
        std::env::args_os(),
        &program::Environment::capture(),
        program::PreparationIo::stdio(&mut logger, &clock),
    )? {
        Preparation::Ready(prepared) => *prepared,
        Preparation::Stopped(stopped) => {
            return Ok(if stopped.code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
    };
    let reports = Reporter::new(logger, clock.clone());
    #[cfg(unix)]
    if let Some(notice) = startup.notice {
        reports.warning(
            "nat.client.parent.notice",
            format_args!("NAT client original parent control: {notice:?}"),
        );
    }
    let result = (|| -> Result<(), Failure> {
        let Some(action) = flags.select(
            select_protocol(tcp.get()? != 0, udp.get()? != 0),
            section.take()?,
            prepared.main().filename,
        )?
        else {
            return Ok(());
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(scheduled::<C>(
                prepared,
                clock,
                action,
                startup,
                reports.clone(),
            ))
    })();
    if let Err(error) = &result {
        reports.message(
            gnunet_program_host::policy::Level::ERROR,
            "nat.client.failure",
            format_args!("NAT command: {error}"),
        );
    }
    Ok(
        if gnunet_program_host::service::retain_diagnostic(result, reports.take_error()).is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        },
    )
}

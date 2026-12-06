//! Installed offline NAMESTORE database tool.
#![forbid(unsafe_code)]

use gnunet_config::{Configuration, ProjectData};
use gnunet_namestore_storage::database::{Maintenance, Selection};
use gnunet_program_host::{
    getopt,
    helpers::{self, Target},
    logging::Logger,
    program::{self, Defaults, Invocation, Preparation, StoppedReason},
    reporting::Reporter,
    shared_clock::SharedClock,
};
use std::{
    io::{self, Write},
    process::ExitCode,
    sync::Arc,
};

const COMMAND: &[u8] = b"gnunet-namestore-dbtool";
type Failure = Box<dyn std::error::Error>;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _written = writeln!(io::stderr().lock(), "gnunet-namestore-dbtool: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Failure> {
    let plugin = Target::new(None);
    let init = Target::new(0);
    let reset = Target::new(0);
    let mut switches = getopt::Options::new();
    switches.add(helpers::flag(
        b'i',
        b"init",
        b"initialize or validate the database",
        init.clone(),
    ));
    switches.add(helpers::flag(
        b'r',
        b"reset",
        b"reset the database, permanently discarding all stored NAMESTORE records",
        reset.clone(),
    ));
    switches.add(helpers::string(
        b'p',
        b"plugin",
        b"PLUGIN",
        b"select the installed NAMESTORE backend",
        plugin.clone(),
    ));
    let clock = SharedClock::native(64)?;
    let config = Configuration::create(Arc::new(ProjectData::default()), Default::default())?;
    let mut logger = Logger::new(COMMAND, std::process::id(), false)?;
    let prepared = program::prepare_installed(
        config,
        Invocation {
            binary_name: COMMAND,
            help: Some(b"Initialize or reset the offline Rust NAMESTORE database."),
            select_default_filename: true,
            defaults: Defaults::Native,
        },
        switches,
        std::env::args_os(),
        &program::Environment::capture(),
        program::PreparationIo::stdio(&mut logger, &clock),
    )?;
    let prepared = match prepared {
        Preparation::Ready(prepared) => prepared,
        Preparation::Stopped(stopped) => {
            return match stopped.reason {
                StoppedReason::Options if stopped.code >= 0 => Ok(()),
                StoppedReason::Logging(error) => Err(error.into()),
                StoppedReason::Malformed(error) => Err(error.into()),
                reason => Err(io::Error::other(format!("PROGRAM stopped: {reason:?}")).into()),
            };
        }
    };
    let reports = Reporter::new(logger, clock);
    let main = prepared.main();
    if !main.arguments.is_empty() {
        reports.warning(
            "namestore.dbtool.arguments",
            format_args!("Superfluous command-line arguments ignored"),
        );
        if let Some(error) = reports.take_error() {
            return Err(error.into());
        }
    }
    let plugin = plugin.get()?;
    let plugin = plugin
        .as_deref()
        .ok_or("select a NAMESTORE database with --plugin")?;
    let action = if reset.get()? != 0 {
        Maintenance::Reset
    } else if init.get()? != 0 {
        Maintenance::Initialize
    } else {
        Maintenance::Open
    };
    Selection::read(main.config, Some(plugin))?.maintain(action)?;
    Ok(())
}

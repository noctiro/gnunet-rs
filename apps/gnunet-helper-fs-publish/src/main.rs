//! Installed publisher helper for the official FS directory scanner.
mod protocol;

use gnunet_fs_host::extraction::{
    MetadataSettings, NativeMetadataAuthorization, PublishHelperEvent, scan_publish_helper,
};
use protocol::{Output, c_bytes};
use std::{
    env,
    error::Error,
    ffi::OsStr,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

const LIBRARY_ENV: &str = "GNUNET_FS_EXTRACTOR_LIBRARY";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Arguments = 1,
    Counting = 2,
    CountMarker = 3,
    Extracting = 4,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((stage, problem)) => {
            let _report = writeln!(io::stderr().lock(), "gnunet-helper-fs-publish: {problem}");
            ExitCode::from(stage as u8)
        }
    }
}

fn run() -> Result<(), (Stage, Box<dyn Error>)> {
    let (input, metadata) = arguments().map_err(|error| (Stage::Arguments, error))?;
    let mut output = Output::new(
        gnunet_native::stdio::stdout_file().map_err(|error| (Stage::Counting, error.into()))?,
    );
    if metadata.is_native_authorized()
        && let Err(error) = silence_plugins()
    {
        output.report_error();
        return Err((Stage::Counting, error.into()));
    }

    let mut stage = Stage::Counting;
    let result = scan_publish_helper(&input, metadata, |event| {
        if matches!(event, PublishHelperEvent::CountingDone) {
            stage = Stage::CountMarker;
        }
        output.event(event)?;
        if stage == Stage::CountMarker {
            stage = Stage::Extracting;
        }
        Ok(())
    });
    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            output.report_error();
            Err((stage, error.into()))
        }
    }
}

fn arguments() -> Result<(PathBuf, MetadataSettings), Box<dyn Error>> {
    let mut args = env::args_os().skip(1);
    let input = args
        .next()
        .ok_or("usage: gnunet-helper-fs-publish INPUT [EXTRACTORS|-]")?;
    let config = args.next();
    if args.next().is_some() || input.is_empty() {
        return Err("usage: gnunet-helper-fs-publish INPUT [EXTRACTORS|-]".into());
    }
    let input = if input == ".." {
        // The exact string `..` is reserved for the directory-end marker.
        PathBuf::from("./..")
    } else {
        PathBuf::from(input)
    };
    Ok((input, metadata(config.as_deref())?))
}

#[expect(
    unsafe_code,
    reason = "The helper accepts explicitly selected native code only at its process boundary"
)]
fn metadata(config: Option<&OsStr>) -> Result<MetadataSettings, Box<dyn Error>> {
    let Some(config) = config else {
        return Ok(MetadataSettings::default());
    };
    if config == "-" {
        return Ok(MetadataSettings::new(true, None, None)?);
    }
    let library = env::var_os(LIBRARY_ENV)
        .ok_or("explicit EXTRACTORS requires GNUNET_FS_EXTRACTOR_LIBRARY")?;
    let settings = MetadataSettings::new(false, Some(c_bytes(config)?), Some(library.into()))?;
    let provider = settings
        .native_configuration()
        .ok_or("missing metadata provider selection")?;
    // SAFETY: the process operator explicitly selects a trusted native library
    // and plugin list and controls their dependencies and loader environment.
    let authority = unsafe { NativeMetadataAuthorization::new(provider.clone()) };
    Ok(settings.with_native_authorization(&authority)?)
}

#[expect(
    unsafe_code,
    reason = "The helper owns early process stdio before starting any native plugin"
)]
fn silence_plugins() -> io::Result<()> {
    // SAFETY: no Rust or foreign standard-stream users have started, and the
    // original stdout already has a separate owned handle for the protocol.
    unsafe { gnunet_native::stdio::suppress_output() }
}

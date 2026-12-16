//! Ordinary raw-stdin/stdout GNUnet Crockford Base32 command.
#![forbid(unsafe_code)]
use std::{
    error::Error,
    fmt,
    io::{self, Write},
    process::ExitCode,
};
type Cause = Box<dyn Error>;
mod descriptors;
mod spool;
mod transform;

#[derive(Debug)]
struct Problem {
    code: u8,
    cause: Cause,
}
impl Problem {
    fn new(code: u8, cause: impl Error + 'static) -> Self {
        Self {
            code,
            cause: Box::new(cause),
        }
    }
    fn message(code: u8, text: &'static str) -> Self {
        Self::new(code, io::Error::other(text))
    }
}
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self.cause.as_ref(), f)
    }
}
impl Error for Problem {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.cause.as_ref())
    }
}
fn main() -> ExitCode {
    match entry() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _actual = writeln!(io::stderr().lock(), "gnunet-base32: {error}");
            ExitCode::from(error.code)
        }
    }
}
fn entry() -> Result<(), Problem> {
    let Some(mode) = parse_options()? else {
        return Ok(());
    };
    transform::run(mode)
}

// Retire parser buffers and callback targets before allocating the I/O driver.
fn parse_options() -> Result<Option<transform::Mode>, Problem> {
    use gnunet_program_host::{
        getopt::Options,
        helpers::{self, Target},
    };
    let decode = Target::new(0);
    let project = gnunet_config::ProjectData::default();
    let mut options = Options::new();
    options.add(helpers::flag(
        b'd',
        b"decode",
        b"decode raw Base32 stdin; otherwise encode raw bytes",
        decode.clone(),
    ));
    options.add(helpers::help(&project, Some(b"Crockford Base32 encoder/decoder. Reads stdin and writes stdout without an extra newline. Decode validates all input before writing stdout; malformed text, including whitespace, fails. Small results stay in a fixed buffer. Larger results use a private disk spool; filesystem errors remain failures. Native termination cancels, retires original stdio and cleans the original spool. No keys, entropy, network, helper child or cryptographic operation.")));
    options.add(helpers::version(env!("CARGO_PKG_VERSION").as_bytes()));
    let mut parsed = options.run(
        b"gnunet-base32 [OPTIONS]",
        std::env::args_os(),
        std::env::var_os("POSIXLY_CORRECT").is_some(),
    );
    io::stdout()
        .lock()
        .write_all(&parsed.output.stdout)
        .map_err(|e| Problem::new(4, e))?;
    io::stderr()
        .lock()
        .write_all(&parsed.output.stderr)
        .map_err(|e| Problem::new(1, e))?;
    if let Some(cause) = parsed.output.failure.take() {
        return Err(Problem::new(1, cause));
    }
    if parsed.code == 0 {
        return Ok(None);
    }
    if parsed.code < 0 {
        return Err(Problem::message(1, "invalid command options"));
    }
    if parsed.remaining().is_none_or(|rest| !rest.is_empty()) {
        return Err(Problem::message(1, "no file operands: input is stdin"));
    }
    let mode = if decode.get().map_err(|e| Problem::new(1, e))? == 0 {
        transform::Mode::Encode
    } else {
        transform::Mode::Decode
    };
    Ok(Some(mode))
}

//! Generate the PEM key and certificate consumed by GNUnet HTTPS transport.

use gnunet_certificate_host::create_transport_credentials;
use std::{
    error::Error,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const USAGE: &str = "Usage: gnunet-transport-certificate-creation KEY CERT";

fn run() -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut args = std::env::args_os().skip(1);
    let key = args.next();
    let certificate = args.next();
    match (key, certificate, args.next()) {
        (Some(help), None, None) if help == "-h" || help == "--help" => {
            writeln!(io::stdout().lock(), "{USAGE}")?;
            Ok(())
        }
        (Some(key), Some(certificate), None) => {
            create_transport_credentials(Path::new(&key), Path::new(&certificate))
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _reported = writeln!(io::stderr().lock(), "{error}");
            ExitCode::FAILURE
        }
    }
}

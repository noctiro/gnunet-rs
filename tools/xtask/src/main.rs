//! Reproducible checks for the current official GNUnet Rust implementation.
use std::{
    env,
    error::Error,
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

mod cargo_selection;
mod checks;
mod conformance;
mod digest;
mod dns_bundle;
mod external_contracts;
mod inputs;
mod licenses;
mod node_stage;
mod profiles;
mod rust_target;
mod verify;
mod worktree;

const USAGE: &str = "usage: cargo xtask check-deps [--package ROOT]|check-image-products --target TRIPLE|check-features|check-noalloc|check-lints|check-external-contracts|check-conformance [--strict] [--no-evidence | --evidence-bundle ROOT]...|check-legacy-conformance [--strict]|check-api-inventory [--strict]|evidence-inputs|verify [all|source|native|native-checks|format|lint|tools|profiles|portable|runtime|test|embedded|reference|daemon-reference] [--log-dir PATH]|stage-node --output PATH [--target TRIPLE] [--install-prefix PATH] [--jobs N] [--hello-dir PATH | --no-hellos] [--locale-dir PATH] [--wfp-package DIR] [--macos-dns-app APP.app]|stage-node-image --output PATH --target TRIPLE [--profile openharmony-small-linux] [--policy PATH] [--jobs N] [--include-nat-helpers]|stage-sdk-licenses --output PATH --target TRIPLE [--target TRIPLE ...]|stage-dns-app-licenses --output PATH --target TRIPLE|bundle-dns-proxy --binary PATH --output PATH --bundle-id ID --app-group GROUP [--version VERSION]|bundle-dns-app --control-binary PATH --provider-binary PATH --output APP.app --bundle-id ID --provider-id ID --app-group GROUP [--version VERSION]";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if writeln!(io::stderr().lock(), "xtask: {error}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::FAILURE
        }
    }
}
fn run() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("workspace root absent")?;
    env::set_current_dir(root)?;
    let mut native = env::args_os().skip(1).peekable();
    if native.next_if(|task| task == "stage-node").is_some() {
        return node_stage::run(root, native);
    }
    if native.next_if(|task| task == "stage-node-image").is_some() {
        return node_stage::run_image(root, native);
    }
    if native
        .next_if(|task| task == "stage-sdk-licenses")
        .is_some()
    {
        return licenses::run(root, licenses::Product::NodeSdk, native);
    }
    if native
        .next_if(|task| task == "stage-dns-app-licenses")
        .is_some()
    {
        return licenses::run(root, licenses::Product::DnsApp, native);
    }
    if native.next_if(|task| task == "check-conformance").is_some() {
        return external_contracts::check_external_release(native);
    }
    let args = native
        .map(|argument| {
            argument
                .into_string()
                .map_err(|_| "expected UTF-8 arguments")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let task = args.first().ok_or(USAGE)?;
    match task.as_str() {
        "bundle-dns-proxy" => return dns_bundle::bundle(&args[1..]),
        "bundle-dns-app" => return dns_bundle::bundle_app(&args[1..]),
        "evidence-inputs" if args.len() == 1 => return conformance::evidence_inputs(),
        "check-external-contracts" if args.len() == 1 => {
            return external_contracts::check_external_contracts();
        }
        "check-legacy-conformance" | "check-api-inventory" => {
            let strict = match args.get(1).map(String::as_str) {
                None => false,
                Some("--strict") => true,
                _ => return Err(USAGE.into()),
            };
            if args.len() > 2 {
                return Err(USAGE.into());
            }
            // This command reports pending compatibility itself. Never append a
            // generic "passed" line that could imply complete conformance.
            return if task == "check-api-inventory" {
                conformance::check_api_inventory(strict)
            } else {
                conformance::check_legacy_conformance(strict)
            };
        }
        "verify" => {
            verify::verify_matrix(&args[1..])?;
        }
        "check-image-products" => {
            let triple = match &args[1..] {
                [flag, triple] if flag == "--target" => triple,
                _ => return Err("usage: cargo xtask check-image-products --target TRIPLE".into()),
            };
            profiles::image_check::run(triple)?;
        }
        "check-deps" => {
            let root = match &args[1..] {
                [] => None,
                [flag, root] if flag == "--package" && !root.is_empty() => Some(root.as_str()),
                _ => return Err("usage: cargo xtask check-deps [--package ROOT]".into()),
            };
            checks::check_deps(root)?;
            if let Some(root) = root {
                writeln!(
                    io::stdout().lock(),
                    "check-deps: workspace declarations and {root} production rules passed"
                )?;
                return Ok(());
            }
        }
        check if args.len() == 1 => match check {
            "check-features" => checks::check_features()?,
            "check-lints" => checks::check_lints()?,
            "check-noalloc" => checks::check_noalloc()?,
            _ => return Err(USAGE.into()),
        },
        _ => return Err(USAGE.into()),
    }
    writeln!(io::stdout().lock(), "{task}: passed")?;
    Ok(())
}

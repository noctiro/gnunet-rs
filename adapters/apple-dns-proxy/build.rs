//! Build the SDK bindings selected by each Apple DNS role.
use std::{
    env,
    error::Error,
    io,
    path::{Path, PathBuf},
    process::Command,
};

const PROVIDER_SOURCE: &str = "src/tcp/endpoint_interface.swift";
const PROVIDER_LIBRARY: &str = "gnunet_dns_endpoint";
const CONTROL_SOURCE: &str = "src/extension/delegate_protocol.m";
const CONTROL_LIBRARY: &str = "gnunet_system_extension_protocol";

fn output(command: &mut Command) -> Result<String, Box<dyn Error>> {
    let result = command.output()?;
    if !result.status.success() {
        return Err(io::Error::other(format!(
            "{command:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        ))
        .into());
    }
    Ok(String::from_utf8(result.stdout)?.trim().to_owned())
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    let os = env::var("CARGO_CFG_TARGET_OS")?;
    let abi = env::var("CARGO_CFG_TARGET_ABI")?;
    let provider = env::var_os("CARGO_FEATURE_PROVIDER").is_some()
        && matches!(os.as_str(), "macos" | "ios" | "visionos")
        && abi != "macabi";
    let control = env::var_os("CARGO_FEATURE_CONTROL").is_some() && os == "macos";
    if !provider && !control {
        return Ok(());
    }
    for name in [
        "DEVELOPER_DIR",
        "TOOLCHAINS",
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "XROS_DEPLOYMENT_TARGET",
    ] {
        println!("cargo::rerun-if-env-changed={name}");
    }

    let (sdk, platform, suffix) = match (os.as_str(), abi.as_str()) {
        ("macos", "") => ("macosx", "macosx", ""),
        ("ios", "") => ("iphoneos", "ios", ""),
        ("ios", "sim") => ("iphonesimulator", "ios", "-simulator"),
        ("visionos", "") => ("xros", "xros", ""),
        ("visionos", "sim") => ("xrsimulator", "xros", "-simulator"),
        _ => return Err(format!("unsupported Apple DNS target: {os}/{abi}").into()),
    };
    let target = env::var("TARGET")?;
    let (arch, _) = target
        .split_once("-apple-")
        .ok_or("expected an Apple Rust target")?;
    let arch = match arch {
        "aarch64" => "arm64",
        "i686" => "i386",
        other => other,
    };
    let deployment = output(
        Command::new(env::var_os("RUSTC").ok_or("missing RUSTC")?).args([
            "--target",
            &target,
            "--print",
            "deployment-target",
        ]),
    )?;
    let (_, version) = deployment
        .split_once('=')
        .ok_or("missing Rust Apple deployment target")?;
    let triple = format!("{arch}-apple-{platform}{version}{suffix}");

    // A parent Xcode invocation can export SDKROOT for a different platform.
    let sdkroot = PathBuf::from(output(Command::new("xcrun").args([
        "--sdk",
        sdk,
        "--show-sdk-path",
    ]))?);
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    println!("cargo::rustc-link-search=native={}", out.display());
    if provider {
        build_provider(sdk, &sdkroot, &triple, &out)?;
    }
    if control {
        build_control(sdk, &sdkroot, &triple, &out)?;
    }
    Ok(())
}

fn build_provider(
    sdk: &str,
    sdkroot: &Path,
    triple: &str,
    out: &Path,
) -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed={PROVIDER_SOURCE}");
    let swiftc = PathBuf::from(output(
        Command::new("xcrun").args(["--sdk", sdk, "--find", "swiftc"]),
    )?);
    let toolchain = swiftc
        .parent()
        .and_then(|bin| bin.parent())
        .ok_or("missing Swift toolchain root")?;
    let status = Command::new(&swiftc)
        .args([
            "-emit-library",
            "-static",
            "-parse-as-library",
            "-application-extension",
            "-Osize",
            "-j1",
            "-module-name",
            PROVIDER_LIBRARY,
            "-target",
            triple,
            "-sdk",
        ])
        .arg(sdkroot)
        .arg("-module-cache-path")
        .arg(out.join("swift-modules"))
        .arg(PROVIDER_SOURCE)
        .arg("-o")
        .arg(out.join(format!("lib{PROVIDER_LIBRARY}.a")))
        .status()?;
    if !status.success() {
        return Err(format!("compiling {PROVIDER_SOURCE} for {triple} failed: {status}").into());
    }

    // Swift objects record their imported overlays and compatibility libraries
    // in Mach-O linker options. Cargo's final linker needs both search roots.
    println!(
        "cargo::rustc-link-search=native={}",
        toolchain.join("lib/swift").join(sdk).display()
    );
    println!(
        "cargo::rustc-link-search=native={}",
        sdkroot.join("usr/lib/swift").display()
    );
    println!("cargo::rustc-link-lib=static:+bundle={PROVIDER_LIBRARY}");
    Ok(())
}

fn build_control(
    sdk: &str,
    sdkroot: &Path,
    triple: &str,
    out: &Path,
) -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed={CONTROL_SOURCE}");
    let object = out.join(format!("{CONTROL_LIBRARY}.o"));
    output(
        Command::new("xcrun")
            .args(["--sdk", sdk, "clang", "-target", triple, "-isysroot"])
            .arg(sdkroot)
            .args(["-fno-objc-arc", "-Werror", "-c", CONTROL_SOURCE, "-o"])
            .arg(&object),
    )?;
    output(
        Command::new("xcrun")
            .args(["--sdk", sdk, "libtool", "-static", "-o"])
            .arg(out.join(format!("lib{CONTROL_LIBRARY}.a")))
            .arg(object),
    )?;
    println!("cargo::rustc-link-lib=static:+bundle={CONTROL_LIBRARY}");
    Ok(())
}

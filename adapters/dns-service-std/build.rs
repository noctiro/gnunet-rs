//! Derive packet-source capabilities from the selected features and target.
use std::env;

fn main() -> Result<(), env::VarError> {
    println!("cargo::rerun-if-changed=build.rs");
    let os = env::var("CARGO_CFG_TARGET_OS")?;
    let abi = env::var("CARGO_CFG_TARGET_ABI")?;
    let apple = env::var_os("CARGO_FEATURE_APPLE_DNS_PROXY").is_some()
        && matches!(os.as_str(), "macos" | "ios" | "visionos")
        && abi != "macabi";
    let windows = env::var_os("CARGO_CFG_WINDOWS").is_some();
    let helper = if windows {
        env::var_os("CARGO_FEATURE_HELPER_PROCESS").is_some()
    } else {
        env::var_os("CARGO_CFG_UNIX").is_some()
            && !matches!(os.as_str(), "ios" | "visionos")
            && env::var_os("CARGO_FEATURE_UNIX_HELPER_PROCESS").is_some()
    };
    let tun = env::var_os("CARGO_FEATURE_TUN_DEVICE").is_some();
    let raw = windows || helper || tun;
    let ip = raw || os == "linux";
    for (name, enabled) in [
        ("apple_dns_proxy", apple),
        ("dns_helper_source", helper),
        ("dns_raw_sources", raw),
        ("dns_ip_sources", ip),
        ("dns_packet_sources", ip || apple),
        (
            "dns_output_cancel",
            tun || windows || os == "linux" || apple,
        ),
    ] {
        println!("cargo::rustc-check-cfg=cfg({name})");
        if enabled {
            println!("cargo::rustc-cfg={name}");
        }
    }
    Ok(())
}

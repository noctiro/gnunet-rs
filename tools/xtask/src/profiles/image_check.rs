//! Cross-check standard image binaries with the SDK's configured native tools.

use super::{
    BuildProfile,
    image_targets::StandardSystem,
    node::{NatHelpers, image_products},
};
use std::{env, error::Error, process::Command};

fn products() -> impl Iterator<Item = BuildProfile> {
    [NatHelpers::Omit, NatHelpers::Include]
        .into_iter()
        .flat_map(image_products)
        .map(|(_, selection)| BuildProfile::image_binary(selection))
}

pub(crate) fn run(triple: &str) -> Result<(), Box<dyn Error>> {
    StandardSystem::for_target(triple)?
        .ok_or_else(|| format!("no standard system image declares Rust target {triple}"))?;
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    for product in products() {
        let status = Command::new(&cargo)
            .args(product.check_args())
            .args(["--release", "--jobs", "1", "--target", triple])
            .status()?;
        if !status.success() {
            return Err(format!(
                "image check for {triple}: {} ({}) failed with {status}",
                product.selection.package, product.selection.features
            )
            .into());
        }
    }
    Ok(())
}

//! Targets shared with desktop CI and the SDK producers.

use crate::checks::{CheckResult, field};
use crate::profiles::image_targets::StandardSystem;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) use crate::rust_target::OperatingSystem as Platform;

impl Platform {
    fn desktop(triple: &str) -> CheckResult<Self> {
        match triple.split('-').nth(2) {
            Some("linux") => Ok(Self::Linux),
            Some("darwin") => Ok(Self::Macos),
            Some("windows") => Ok(Self::Windows),
            Some("freebsd") => Ok(Self::FreeBsd),
            _ => Err(format!("unknown desktop target: {triple}").into()),
        }
    }

    fn is_desktop(self) -> bool {
        matches!(
            self,
            Self::Linux | Self::Macos | Self::Windows | Self::FreeBsd
        )
    }
}

#[derive(Clone, Copy)]
pub(super) enum TargetScope {
    Combined,
    Triple(&'static str),
    All,
    Desktop,
    DesktopExcept(Platform),
    Sdk,
    Platforms(&'static [Platform]),
}

impl TargetScope {
    pub(super) fn includes(self, target: &Target) -> bool {
        match self {
            Self::Combined | Self::Triple(_) => false,
            Self::All => true,
            Self::Desktop => target.platform.is_desktop(),
            Self::DesktopExcept(excluded) => {
                target.platform.is_desktop() && target.platform != excluded
            }
            Self::Sdk => target.sdk,
            Self::Platforms(platforms) => platforms.contains(&target.platform),
        }
    }

    pub(super) const fn explicit_target(self) -> Option<&'static str> {
        match self {
            Self::Combined => Some("all"),
            Self::Triple(triple) => Some(triple),
            _ => None,
        }
    }
}

pub(super) struct Target {
    pub(super) triple: String,
    pub(super) platform: Platform,
    sdk: bool,
}

pub(super) fn inventory() -> CheckResult<Vec<Target>> {
    const DESKTOP: &str = include_str!("../../../../ci/desktop/profiles.json");
    const APPLE_SDK: &str = include_str!("../../../../../platform/apple/targets.tsv");

    let mut targets = BTreeMap::new();
    let mut sdk_targets = BTreeSet::new();
    let desktop: Vec<Value> = serde_json::from_str(DESKTOP)?;
    for profile in &desktop {
        let triple = field(profile, "target")?;
        // Multiple packaged FreeBSD versions have the same Rust target.
        targets.insert(triple.to_owned(), Platform::desktop(triple)?);
    }
    for (system, platform) in [
        (StandardSystem::Android, Platform::Android),
        (StandardSystem::OpenHarmony, Platform::OpenHarmony),
    ] {
        for triple in system.targets()? {
            insert_sdk(&mut targets, &mut sdk_targets, triple, platform)?;
        }
    }
    for triple in APPLE_SDK
        .lines()
        .filter_map(|row| row.split_ascii_whitespace().next())
    {
        let platform = match triple.split('-').nth(2) {
            Some("darwin") => Platform::Macos,
            Some("ios") if triple.ends_with("-macabi") => Platform::MacCatalyst,
            Some("ios") => Platform::Ios,
            Some("visionos") => Platform::VisionOs,
            Some("tvos") => Platform::TvOs,
            _ => return Err(format!("unknown Apple SDK target: {triple}").into()),
        };
        insert_sdk(&mut targets, &mut sdk_targets, triple, platform)?;
    }
    for required in [
        Platform::Linux,
        Platform::Macos,
        Platform::Windows,
        Platform::FreeBsd,
        Platform::Ios,
        Platform::VisionOs,
        Platform::TvOs,
        Platform::MacCatalyst,
        Platform::Android,
        Platform::OpenHarmony,
    ] {
        if !targets.values().any(|platform| *platform == required) {
            return Err(format!("production graph has no target for {required:?}").into());
        }
    }
    Ok(targets
        .into_iter()
        .map(|(triple, platform)| Target {
            sdk: sdk_targets.contains(&triple),
            triple,
            platform,
        })
        .collect())
}

fn insert_sdk(
    targets: &mut BTreeMap<String, Platform>,
    sdk_targets: &mut BTreeSet<String>,
    triple: &str,
    platform: Platform,
) -> CheckResult<()> {
    if !sdk_targets.insert(triple.to_owned()) {
        return Err(format!("duplicate SDK target: {triple}").into());
    }
    if *targets.entry(triple.to_owned()).or_insert(platform) != platform {
        return Err(format!("conflicting SDK platform for {triple}").into());
    }
    Ok(())
}

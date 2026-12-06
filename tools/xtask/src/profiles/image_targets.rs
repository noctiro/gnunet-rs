//! Standard system images use the ABIs from their platform's SDK producer.

use std::{collections::BTreeSet, error::Error};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StandardSystem {
    Android,
    OpenHarmony,
}

impl StandardSystem {
    pub(crate) fn targets(self) -> Result<Vec<&'static str>> {
        const ANDROID: &str = include_str!("../../../../platform/android/sdk-profile.properties");
        const OPENHARMONY: &str = include_str!("../../../../platform/openharmony/abis.tsv");

        let source = match self {
            Self::Android => ANDROID,
            Self::OpenHarmony => OPENHARMONY,
        };
        let mut targets = Vec::new();
        let mut abis = BTreeSet::new();
        for line in source
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let (abi, triple) = match self {
                Self::Android => {
                    let Some(row) = line.strip_prefix("target.") else {
                        continue;
                    };
                    let (abi, fields) =
                        row.split_once('=').ok_or("invalid Android target entry")?;
                    let mut fields = fields.split_ascii_whitespace();
                    let (Some(triple), Some(_compiler), None) =
                        (fields.next(), fields.next(), fields.next())
                    else {
                        return Err(format!("invalid Android ABI entry: {line}").into());
                    };
                    (abi, triple)
                }
                Self::OpenHarmony => {
                    let mut fields = line.split_ascii_whitespace();
                    let (Some(abi), Some(triple), None) =
                        (fields.next(), fields.next(), fields.next())
                    else {
                        return Err(format!("invalid OpenHarmony ABI entry: {line}").into());
                    };
                    (abi, triple)
                }
            };
            if abi.is_empty() || !abis.insert(abi) || targets.contains(&triple) {
                return Err(
                    format!("empty or duplicate ABI or Rust target in {self:?}: {line}").into(),
                );
            }
            targets.push(triple);
        }
        if targets.is_empty() {
            return Err(format!("no Rust targets for {self:?}").into());
        }
        Ok(targets)
    }

    pub(crate) fn for_target(triple: &str) -> Result<Option<Self>> {
        let mut selected = None;
        for system in [Self::Android, Self::OpenHarmony] {
            if system.targets()?.contains(&triple) && selected.replace(system).is_some() {
                return Err(format!("multiple image profiles declare target {triple}").into());
            }
        }
        Ok(selected)
    }
}

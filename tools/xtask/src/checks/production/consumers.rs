//! Permissions on requests made by manifests, before target and feature selection.

use super::{CheckResult, Consumers, Role, policy};
use std::collections::{BTreeMap, BTreeSet};

type Profiles = BTreeSet<&'static [&'static str]>;
#[derive(Default)]
struct Provider {
    all_consumers: bool,
    ordinary: Profiles,
    consumers: BTreeMap<&'static str, Profiles>,
}
pub(in crate::checks) struct ConsumerContracts(BTreeMap<&'static str, Provider>);

impl ConsumerContracts {
    pub(in crate::checks) fn new() -> Self {
        let mut by_dependency = BTreeMap::<_, Provider>::new();
        for rule in policy::boundaries() {
            if let Role::Features {
                package,
                expected,
                coverage,
            } = rule.role
            {
                let provider = by_dependency.entry(package).or_default();
                provider.all_consumers |= coverage == Consumers::All;
                if coverage == Consumers::Ordinary {
                    provider.ordinary.insert(expected);
                }
                provider
                    .consumers
                    .entry(rule.selection.package)
                    .or_default()
                    .insert(expected);
            }
        }
        Self(by_dependency)
    }

    pub(in crate::checks) fn check_edge(
        &self,
        consumer: &str,
        dependency: &str,
        fixed: &[&str],
        by_feature: Option<&BTreeMap<&str, BTreeSet<&str>>>,
    ) -> CheckResult<()> {
        let Some(provider) = self.0.get(dependency) else {
            return Ok(());
        };
        let profiles = match provider.consumers.get(consumer) {
            Some(profiles) => profiles,
            None if provider.all_consumers => {
                return Err(
                    format!("{consumer} -> {dependency} has no resolved feature contract").into(),
                );
            }
            None if provider.ordinary.is_empty() => return Ok(()),
            None => &provider.ordinary,
        };
        let supports_fixed = |profile: &&[&str]| fixed.iter().all(|f| profile.contains(f));
        if !profiles.iter().any(supports_fixed) {
            return Err(format!("{consumer} -> {dependency}: no resolved feature contract permits the declared features [{}]", fixed.join(", ")).into());
        }
        for (&origin, requested) in by_feature.into_iter().flatten() {
            if !profiles
                .iter()
                .filter(|p| supports_fixed(p))
                .any(|p| requested.iter().all(|f| p.contains(f)))
            {
                let features: Vec<_> = fixed
                    .iter()
                    .copied()
                    .chain(requested.iter().copied())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                return Err(format!("{consumer}/{origin} -> {dependency}: no resolved feature contract permits [{}]", features.join(", ")).into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_feature_cannot_merge_distinct_profiles() -> CheckResult<()> {
        let profiles: Profiles = [&["client"][..], &["service"][..]].into();
        let contracts = ConsumerContracts(
            [(
                "core",
                Provider {
                    all_consumers: true,
                    ordinary: Profiles::new(),
                    consumers: [("host", profiles)].into(),
                },
            )]
            .into(),
        );
        let split = [
            ("frontend", ["client"].into()),
            ("daemon", ["service"].into()),
        ]
        .into();
        contracts.check_edge("host", "core", &[], Some(&split))?;
        for (fixed, forwarded) in [
            (&["service"][..], &["client"][..]),
            (&[][..], &["service", "client"][..]),
        ] {
            let joined = [("both", forwarded.iter().copied().collect())].into();
            let error = contracts
                .check_edge("host", "core", fixed, Some(&joined))
                .err()
                .ok_or("requests from different profiles combined")?;
            if error.to_string()
                != "host/both -> core: no resolved feature contract permits [client, service]"
            {
                return Err(format!("wrong combined feature diagnostic: {error}").into());
            }
        }
        Ok(())
    }
}

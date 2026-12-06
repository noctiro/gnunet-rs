//! Evaluate one Cargo tree without unifying versions, targets or root features.

use super::{CheckResult, ProductionBoundary, Role};

struct Row<'a> {
    depth: usize,
    name: &'a str,
    features: &'a str,
}

pub(super) struct Closure<'a>(Vec<Row<'a>>);

impl<'a> Closure<'a> {
    pub(super) fn parse(tree: &'a str, root: &str) -> CheckResult<Self> {
        let mut rows = Vec::new();
        let mut max_depth = 0;
        for line in tree.lines() {
            let (depth, body) = line.split_once('\t').ok_or("missing Cargo tree depth")?;
            let depth: usize = depth.parse()?;
            let (package, features) = body.rsplit_once('\t').ok_or("missing Cargo features")?;
            let name = package
                .split_whitespace()
                .next()
                .ok_or("missing Cargo package")?;
            if depth > max_depth || (depth == 0 && (!rows.is_empty() || name != root)) {
                return Err(format!("unexpected production graph row: {line}").into());
            }
            rows.push(Row {
                depth,
                name,
                features: features.strip_suffix(" (*)").unwrap_or(features),
            });
            max_depth = depth + 1;
        }
        if rows.is_empty() {
            return Err("production graph root absent".into());
        }
        Ok(Self(rows))
    }

    fn position(&self, item: &str) -> Option<usize> {
        let (name, feature) = item
            .split_once('/')
            .map_or((item, None), |(n, f)| (n, Some(f)));
        self.0.iter().position(|row| {
            row.name == name
                && feature.is_none_or(|f| row.features.split(',').any(|actual| actual == f))
        })
    }

    // Cargo unifies features within this graph. Report a path to the package;
    // the feature request itself can come from a different parent.
    fn path(&self, index: usize) -> String {
        let mut depth = self.0[index].depth;
        let mut path = vec![self.0[index].name];
        for row in self.0[..index].iter().rev() {
            if row.depth < depth {
                path.push(row.name);
                depth = row.depth;
            }
        }
        path.reverse();
        path.join(" -> ")
    }

    pub(super) fn validate(&self, policy: &ProductionBoundary, context: &str) -> CheckResult<()> {
        let direct = matches!(policy.role, Role::DirectPackages { .. });
        let position = |item: &str| {
            if direct {
                self.0
                    .iter()
                    .position(|row| row.depth == 1 && row.name == item)
            } else {
                self.position(item)
            }
        };
        let require = |item: &str| -> CheckResult<()> {
            if position(item).is_none() {
                if direct {
                    return Err(format!("{context}: missing direct dependency {item}").into());
                }
                return Err(format!("{context}: production closure omits {item}").into());
            }
            Ok(())
        };
        let unexpected = |index: usize, item: &str| -> CheckResult<()> {
            let reason = if direct {
                "unexpected direct dependency"
            } else {
                "production closure reaches"
            };
            Err(format!(
                "{context}: {reason} {item} (package path: {})",
                self.path(index)
            )
            .into())
        };
        let exclude = |item: &str| -> CheckResult<()> {
            match position(item) {
                Some(index) => unexpected(index, item),
                None => Ok(()),
            }
        };
        for item in policy.requires {
            require(item)?;
        }
        for item in policy.excludes {
            exclude(item)?;
        }
        match policy.role {
            Role::Component | Role::DirectPackages { exact: false } => {}
            Role::DirectPackages { exact: true } => {
                if let Some((index, row)) = self
                    .0
                    .iter()
                    .enumerate()
                    .find(|(_, row)| row.depth == 1 && !policy.requires.contains(&row.name))
                {
                    return unexpected(index, row.name);
                }
            }
            Role::Features {
                package, expected, ..
            } => {
                require(package)?;
                for (index, row) in self
                    .0
                    .iter()
                    .enumerate()
                    .filter(|(_, row)| row.name == package)
                {
                    let features = || {
                        row.features
                            .split(',')
                            .filter(|feature| !feature.is_empty())
                    };
                    if let Some(extra) = features().find(|feature| !expected.contains(feature)) {
                        return unexpected(index, &format!("{package}/{extra}"));
                    }
                    if let Some(missing) = expected
                        .iter()
                        .find(|&&feature| !features().any(|f| f == feature))
                    {
                        return Err(format!("{context}: production closure omits {package}/{missing} (package path: {})", self.path(index)).into());
                    }
                }
            }
            Role::Inactive => {
                if let Some(dependency) = self.0.get(1) {
                    return unexpected(1, dependency.name);
                }
            }
            Role::Facade { purpose, owner } => {
                if let Some(owner) = owner {
                    require(owner)?;
                }
                for item in purpose.exclusions() {
                    exclude(item)?;
                }
                if let Some((index, row)) = self
                    .0
                    .iter()
                    .enumerate()
                    .find(|(_, row)| !purpose.permits_package(row.name, owner))
                {
                    return unexpected(index, row.name);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_direct_contract_distinguishes_a_runtime_dependency_from_its_client() -> CheckResult<()>
    {
        let root = "base";
        let policy = ProductionBoundary::only_direct(root, &["runtime"]);
        let indirect = "0\tbase v1\t\n1\truntime v1\t\n2\tnative v1\t";
        Closure::parse(indirect, root)?.validate(&policy, root)?;
        let tree = format!("{indirect}\n1\tnative v1\t (*)");
        let error = Closure::parse(&tree, root)?
            .validate(&policy, root)
            .err()
            .ok_or("unexpected direct edge was accepted")?;
        if error.to_string()
            != "base: unexpected direct dependency native (package path: base -> native)"
        {
            return Err(error);
        }
        let error = Closure::parse("0\tbase v1\t\n1\tbridge v1\t\n2\truntime v1\t", root)?
            .validate(&policy, root)
            .err()
            .ok_or("indirect dependency supplied a required direct edge")?;
        if error.to_string() != "base: missing direct dependency runtime" {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn an_inactive_target_rejects_even_an_unknown_external_dependency() -> CheckResult<()> {
        let policy = ProductionBoundary::inactive("nss", super::super::TargetScope::Combined);
        Closure::parse("0\tnss v1\t", "nss")?.validate(&policy, "Windows")?;
        let with_dependency = Closure::parse("0\tnss v1\t\n1\tfuture-crate v1\t", "nss")?;
        let error = with_dependency
            .validate(&policy, "Windows")
            .err()
            .ok_or("inactive target accepted a runtime dependency")?;
        if !error
            .to_string()
            .contains("package path: nss -> future-crate")
        {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn separate_targets_and_package_versions_report_the_actual_violation() -> CheckResult<()> {
        let policy = ProductionBoundary::new("service", &["socket/backend"], &["socket/extra"]);
        let linux = Closure::parse("0\tservice v1\t\n1\tsocket v1\tbackend (*)", "service")?;
        linux.validate(&policy, "Linux")?;

        let windows = Closure::parse("0\tservice v1\t\n1\tsocket v1\t", "service")?;
        let error = windows
            .validate(&policy, "Windows")
            .err()
            .ok_or("missing feature accepted")?;
        if error.to_string() != "Windows: production closure omits socket/backend" {
            return Err(format!("wrong missing-feature diagnostic: {error}").into());
        }

        let leaking = Closure::parse(
            concat!(
                "0\tservice v1\t\n1\tclient v1\t\n2\tsocket v1\tbackend\n",
                "1\tlauncher v1\t\n2\tsocket v2\textra (*)"
            ),
            "service",
        )?;
        let error = leaking
            .validate(&policy, "App")
            .err()
            .ok_or("excluded feature accepted")?;
        if error.to_string()
            != "App: production closure reaches socket/extra (package path: service -> launcher -> socket)"
        {
            return Err(format!("wrong version or dependency path: {error}").into());
        }
        Ok(())
    }

    #[test]
    fn invalid_depth_or_multiple_roots_cannot_supply_capabilities() {
        for tree in [
            "",
            "1\tservice v1\t",
            "0\tother v1\t",
            "0\tservice v1\t\n2\tsocket v1\t",
            "0\tservice v1\t\n0\tother v1\t",
        ] {
            assert!(Closure::parse(tree, "service").is_err());
        }
    }

    #[test]
    fn the_foundation_and_compact_clients_reject_unrelated_packages() -> CheckResult<()> {
        use super::super::facade::{self, FACADE};

        let foundation = facade::boundaries()
            .find(|boundary| {
                matches!(
                    boundary.role,
                    Role::Facade {
                        purpose: facade::Purpose::Foundation,
                        ..
                    }
                )
            })
            .ok_or("facade foundation absent")?;
        let minimal = concat!(
            "0\tgnunet v1\t\n1\tgnunet-client v1\t\n1\tgnunet-resources v1\t\n",
            "1\tgnunet-types v1\t\n1\tgnunet-wire v1\t"
        );
        Closure::parse(minimal, FACADE)?.validate(&foundation, "minimal")?;
        let expanded = format!("{minimal}\n2\tbytes v1\t");
        if Closure::parse(&expanded, FACADE)?
            .validate(&foundation, "minimal")
            .is_ok()
        {
            return Err("minimal facade admitted an external package".into());
        }

        let compact = facade::boundaries()
            .find(|boundary| {
                matches!(
                    boundary.role,
                    Role::Facade {
                        owner: Some("gnunet-consensus-client-host"),
                        ..
                    }
                )
            })
            .ok_or("compact consensus client absent")?;
        let client = concat!(
            "0\tgnunet v1\t\n1\tgnunet-consensus-client-host v1\t\n",
            "2\tgnunet-client-host v1\t\n2\tbytes v1\t"
        );
        Closure::parse(client, FACADE)?.validate(&compact, "compact")?;
        let expanded = format!("{client}\n2\tgnunet-vpn v1\t");
        let failure = Closure::parse(&expanded, FACADE)?
            .validate(&compact, "compact")
            .err()
            .ok_or("compact client admitted unrelated portable package")?;
        if !failure
            .to_string()
            .contains("gnunet-consensus-client-host -> gnunet-vpn")
        {
            return Err(format!("wrong compact client dependency path: {failure}").into());
        }
        Ok(())
    }
}

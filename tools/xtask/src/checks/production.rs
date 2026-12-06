//! Independent production leaf and feature closures resolved by Cargo.

mod closure;
mod consumers;
pub(super) mod facade;
mod policy;
mod targets;

use self::{closure::Closure, targets::TargetScope};
use super::{CheckResult, cargo_stdout};
use crate::cargo_selection::{Features, PackageSelection};
use std::collections::BTreeMap;

pub(super) use consumers::ConsumerContracts;

#[derive(Clone, Copy)]
enum Role {
    Component,
    /// Required and excluded package names refer only to the root's direct edges.
    DirectPackages {
        exact: bool,
    },
    /// Every resolved copy of this dependency must expose exactly these features.
    Features {
        package: &'static str,
        expected: &'static [&'static str],
        coverage: Consumers,
    },
    /// The package has no implementation on this target.
    Inactive,
    Facade {
        purpose: facade::Purpose,
        owner: Option<&'static str>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Consumers {
    /// Every normal consumer of the library must declare an exact contract.
    All,
    /// This entry point limits how it uses a general-purpose library.
    Selected,
    /// Other consumers may request a subset of this ordinary client profile.
    Ordinary,
}

#[derive(Clone, Copy)]
struct ProductionBoundary {
    selection: PackageSelection<'static>,
    scope: TargetScope,
    requires: &'static [&'static str],
    excludes: &'static [&'static str],
    role: Role,
}

impl ProductionBoundary {
    const fn new(
        package: &'static str,
        requires: &'static [&'static str],
        excludes: &'static [&'static str],
    ) -> Self {
        Self::from_selection(
            PackageSelection::new(package, Features::Default),
            requires,
            excludes,
        )
    }

    const fn from_selection(
        selection: PackageSelection<'static>,
        requires: &'static [&'static str],
        excludes: &'static [&'static str],
    ) -> Self {
        Self {
            selection,
            scope: TargetScope::Desktop,
            requires,
            excludes,
            role: Role::Component,
        }
    }

    const fn inactive(package: &'static str, scope: TargetScope) -> Self {
        Self {
            role: Role::Inactive,
            ..Self::new(package, &[], &[]).on(scope)
        }
    }

    const fn direct_packages(
        root: &'static str,
        requires: &'static [&'static str],
        excludes: &'static [&'static str],
    ) -> Self {
        const fn check_names(mut names: &[&str]) {
            while let [name, rest @ ..] = names {
                assert!(!name.is_empty(), "missing direct dependency name");
                let mut bytes = name.as_bytes();
                while let [byte, tail @ ..] = bytes {
                    assert!(
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'),
                        "direct dependency rules accept package names only"
                    );
                    bytes = tail;
                }
                names = rest;
            }
        }
        check_names(requires);
        check_names(excludes);
        Self {
            role: Role::DirectPackages { exact: false },
            ..Self::new(root, requires, excludes)
        }
    }

    /// Every listed package must be directly usable. Any other direct runtime
    /// edge changes the contract, including a package already linked indirectly.
    const fn only_direct(root: &'static str, packages: &'static [&'static str]) -> Self {
        Self {
            role: Role::DirectPackages { exact: true },
            ..Self::direct_packages(root, packages, &[]).on(TargetScope::All)
        }
    }

    const fn features_of(
        root: &'static str,
        package: &'static str,
        expected: &'static [&'static str],
    ) -> Self {
        Self::new(root, &[], &[])
            .on(TargetScope::All)
            .expect_features(package, expected)
    }

    /// Check the dependency's exact features alongside this entry point's
    /// required and excluded capabilities in the same resolved target graph.
    const fn expect_features(
        self,
        package: &'static str,
        expected: &'static [&'static str],
    ) -> Self {
        self.feature_contract(package, expected, Consumers::All)
    }

    const fn feature_contract(
        self,
        package: &'static str,
        expected: &'static [&'static str],
        coverage: Consumers,
    ) -> Self {
        assert!(matches!(self.role, Role::Component));
        Self {
            role: Role::Features {
                package,
                expected,
                coverage,
            },
            ..self
        }
        .on(self.scope)
    }

    const fn facade(mut self, purpose: facade::Purpose, owner: Option<&'static str>) -> Self {
        self.role = Role::Facade { purpose, owner };
        self
    }

    const fn with_features(mut self, features: &'static str) -> Self {
        self.selection.features = Features::Only(features);
        self
    }

    const fn on(mut self, scope: TargetScope) -> Self {
        assert!(
            !matches!(scope, TargetScope::Combined)
                || (self.requires.is_empty() && !matches!(self.role, Role::Features { .. })),
            "a combined target tree can exclude a capability but cannot require it on every target"
        );
        self.scope = scope;
        self
    }
}

pub(super) fn check(root: Option<&str>) -> CheckResult<()> {
    let targets = targets::inventory()?;
    let mut jobs = BTreeMap::<_, Vec<_>>::new();
    for boundary in policy::boundaries()
        .chain(facade::boundaries())
        .filter(|b| root.is_none_or(|package| b.selection.package == package))
    {
        let configured = targets
            .iter()
            .filter(|target| boundary.scope.includes(target))
            .map(|target| target.triple.as_str());
        // A rule selects either the target matrix or one explicit Cargo target.
        let mut selected = boundary
            .scope
            .explicit_target()
            .into_iter()
            .chain(configured)
            .peekable();
        if selected.peek().is_none() {
            return Err(format!(
                "{} production policy has no target ({})",
                boundary.selection.package, boundary.selection.features
            )
            .into());
        }
        for target in selected {
            jobs.entry((boundary.selection, target))
                .or_default()
                .push(boundary);
        }
    }
    if jobs.is_empty() {
        return Err(format!(
            "no resolved production rules for {}",
            root.unwrap_or("the workspace")
        )
        .into());
    }
    let mut failures = Vec::new();
    for ((selection, target), boundaries) in jobs {
        if let Err(error) = check_selection(selection, target, &boundaries) {
            failures.push(error.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n").into())
    }
}

fn check_selection(
    selection: PackageSelection<'_>,
    target: &str,
    boundaries: &[ProductionBoundary],
) -> CheckResult<()> {
    let context = format!("{} on {target} ({})", selection.package, selection.features);
    // Only inactive targets must also exclude compiler plugins.
    let edges = if boundaries
        .iter()
        .any(|rule| matches!(rule.role, Role::Inactive))
    {
        NormalEdges::All
    } else {
        NormalEdges::Runtime
    };
    let tree =
        cargo_tree(selection, target, edges).map_err(|error| format!("{context}: {error}"))?;
    let selected =
        Closure::parse(&tree, selection.package).map_err(|error| format!("{context}: {error}"))?;
    for boundary in boundaries {
        selected.validate(boundary, &context)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum NormalEdges {
    Runtime,
    All,
}

fn cargo_tree(
    selection: PackageSelection<'_>,
    target: &str,
    edges: NormalEdges,
) -> CheckResult<String> {
    let mut args = tree_args(target, edges);
    args.extend(selection.args());
    Ok(String::from_utf8(cargo_stdout(&args)?)?)
}

fn tree_args(target: &str, edges: NormalEdges) -> Vec<&str> {
    vec![
        "tree",
        "--target",
        target,
        "--edges",
        match edges {
            NormalEdges::Runtime => "normal,no-proc-macro",
            NormalEdges::All => "normal",
        },
        "--prefix",
        "depth",
        "--format",
        "\t{p}\t{f}",
        "--color",
        "never",
        "--locked",
        "--offline",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_consumers_of_profiled_dependencies_require_a_contract() -> CheckResult<()> {
        for (owner, dependency) in [
            ("gnunet-pils", crate::profiles::SESSION_CRYPTO),
            ("gnunet-dht", "gnunet-block"),
            ("gnunet-block", "gnunet-crypto"),
            ("gnunet-namecache", "gnunet-gnscrypto"),
            ("gnunet-nat-test-host", "gnunet-nat-host"),
            ("gnunet-nat-auto-cli", "gnunet-nat-test-host"),
            ("gnunet-nat-host", "gnunet-nat-helper-host"),
        ] {
            let contracts = ConsumerContracts::new();
            contracts.check_edge(owner, dependency, &[], None)?;
            let error = contracts
                .check_edge("new-consumer", dependency, &[], None)
                .err()
                .ok_or_else(|| format!("unprofiled consumer of {dependency} admitted"))?;
            if !error
                .to_string()
                .contains(&format!("new-consumer -> {dependency}"))
            {
                return Err(error);
            }
        }
        Ok(())
    }

    #[test]
    fn nat_auto_excludes_the_service_host_even_without_its_provider_features() -> CheckResult<()> {
        let root = "gnunet-nat-auto-cli";
        let host = "gnunet-nat-host";
        let policy = policy::boundaries()
            .find(|rule| rule.selection.package == root && rule.excludes.contains(&host))
            .ok_or("NAT-AUTO command has no service-host exclusion")?;
        let tree =
            format!("0\t{root} v1\t\n1\tgnunet-nat-test-host v1\tauto-command\n2\t{host} v1\t");
        let error = Closure::parse(&tree, root)?
            .validate(&policy, root)
            .err()
            .ok_or("NAT-AUTO command accepted the featureless service host")?;
        if !error
            .to_string()
            .contains(&format!("{root} -> gnunet-nat-test-host -> {host}"))
        {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn a_nat_monitor_cannot_enable_raw_sockets_through_its_native_dependency() -> CheckResult<()> {
        let root = "gnunet-nat-test-host";
        let selection = PackageSelection::new(root, Features::Only("monitor-command"));
        let raw = "gnunet-native/raw-nat";
        let rule = policy::boundaries()
            .find(|rule| rule.selection == selection && rule.excludes.contains(&raw))
            .ok_or("missing NAT monitor helper boundary")?;
        let with_raw = PackageSelection::new(
            root,
            Features::Only("monitor-command,gnunet-native/raw-nat"),
        );
        let tree = cargo_tree(with_raw, "x86_64-pc-windows-msvc", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, root)?
            .validate(&rule, root)
            .err()
            .ok_or("NAT monitor accepted raw sockets")?;
        let message = error.to_string();
        if !message.contains(raw) || !message.contains("package path: gnunet-nat-test-host ->") {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn shared_frames_do_not_grant_validation_plugins_or_payload_decryption() -> CheckResult<()> {
        for (root, dependency, expanded) in [
            (
                "gnunet-dht",
                "gnunet-block",
                "shared-frame,gnunet-block/plugins",
            ),
            (
                "gnunet-namecache",
                "gnunet-gnscrypto",
                "shared-frame,gnunet-gnscrypto/payload",
            ),
        ] {
            let selection = PackageSelection::new(root, Features::Only("shared-frame"));
            let rule = policy::boundaries()
                .find(|r| {
                    r.selection == selection
                        && matches!(r.role, Role::Features { package, .. } if package == dependency)
                })
                .ok_or_else(|| format!("{root}/shared-frame has no {dependency} contract"))?;
            let expanded = PackageSelection::new(root, Features::Only(expanded));
            let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
            let error = Closure::parse(&tree, root)?
                .validate(&rule, root)
                .err()
                .ok_or_else(|| {
                    format!("{root} accepted unrelated capabilities from {dependency}")
                })?;
            if !error
                .to_string()
                .contains(&format!("package path: {root} -> {dependency}"))
            {
                return Err(error);
            }
        }
        Ok(())
    }

    #[test]
    fn public_threshold_allocation_does_not_enable_distributed_key_generation_math()
    -> CheckResult<()> {
        let plain = PackageSelection::new("gnunet", Features::Only("secretsharing-alloc"));
        let rule = policy::boundaries()
            .find(|b| b.selection == plain && b.excludes.contains(&"gnunet-secretsharing/fair"))
            .ok_or("threshold allocation has no FAIR exclusion")?;
        let expanded = PackageSelection::new(
            "gnunet",
            Features::Only("secretsharing-alloc,gnunet-secretsharing?/fair"),
        );
        let tree = cargo_tree(expanded, "x86_64-unknown-linux-gnu", NormalEdges::Runtime)?;
        let error = Closure::parse(&tree, plain.package)?
            .validate(&rule, "secretsharing-alloc")
            .err()
            .ok_or("the facade admitted FAIR through a forwarded feature")?;
        if !error
            .to_string()
            .contains("gnunet-secretsharing/fair (package path: gnunet -> gnunet-secretsharing)")
        {
            return Err(error);
        }
        Ok(())
    }

    #[test]
    fn transport_direct_dependencies_belong_to_the_foreground() -> CheckResult<()> {
        const ROOT: &str = "gnunet-transport-service-host";
        const NATIVE: &str = "gnunet-native";
        const STORE: &str = "gnunet-transport-dv-store-host";
        let policy = |features| {
            policy::boundaries()
                .find(|rule| {
                    rule.selection == PackageSelection::new(ROOT, features)
                        && matches!(rule.role, Role::DirectPackages { .. })
                })
                .ok_or("TRANSPORT direct dependency policy missing")
        };
        let library = policy(Features::Default)?;
        let foreground = policy(Features::Only("program"))?;
        let indirect = format!(
            "0\t{ROOT} v1\t\n1\tgnunet-transport-dv-bridge-host v1\t\n2\t{STORE} v1\t\n3\t{NATIVE} v1\t"
        );
        Closure::parse(&indirect, ROOT)?.validate(&library, "default")?;
        for (direct, missing) in [(NATIVE, STORE), (STORE, NATIVE)] {
            // Cargo can print a duplicate row even when the first occurrence
            // of this package was reached through the bridge.
            let tree = format!("{indirect}\n1\t{direct} v1\t (*)");
            let closure = Closure::parse(&tree, ROOT)?;
            for (rule, context, expected) in [
                (
                    &library,
                    "default",
                    format!(
                        "default: unexpected direct dependency {direct} (package path: {ROOT} -> {direct})"
                    ),
                ),
                (
                    &foreground,
                    "program",
                    format!("program: missing direct dependency {missing}"),
                ),
            ] {
                let error = closure
                    .validate(rule, context)
                    .err()
                    .ok_or_else(|| format!("expected {expected}"))?;
                if error.to_string() != expected {
                    return Err(error);
                }
            }
        }
        let tree = format!("{indirect}\n1\t{STORE} v1\t (*)\n1\t{NATIVE} v1\t (*)");
        Closure::parse(&tree, ROOT)?.validate(&foreground, "program")
    }

    #[test]
    fn transport_foreground_cannot_acquire_the_executables_process_driver() -> CheckResult<()> {
        const PACKAGE: &str = "gnunet-transport-service-host";
        const DRIVER: &str = "gnunet-program-host/service-runtime";
        let boundary = policy::boundaries()
            .find(|rule| {
                rule.selection == PackageSelection::new(PACKAGE, Features::Only("program"))
                    && rule.excludes.contains(&DRIVER)
            })
            .ok_or("missing TRANSPORT foreground policy")?;
        let tree = cargo_tree(
            PackageSelection::new(
                PACKAGE,
                Features::Only("program,gnunet-program-host?/service-runtime"),
            ),
            "x86_64-pc-windows-msvc",
            NormalEdges::Runtime,
        )?;
        let error = Closure::parse(&tree, PACKAGE)?
            .validate(&boundary, PACKAGE)
            .err()
            .ok_or("TRANSPORT foreground accepted executable process ownership")?;
        let message = error.to_string();
        if !message.contains(DRIVER) || !message.contains(&format!("package path: {PACKAGE} ->")) {
            return Err(format!("wrong TRANSPORT boundary failure: {message}").into());
        }
        Ok(())
    }

    #[test]
    fn isolated_clients_reject_service_packages_and_unified_host_features() -> CheckResult<()> {
        for (client, selection, violation) in [
            (
                "official-core-client",
                "official-core-client,official-core",
                "gnunet-core-host",
            ),
            (
                "official-pils-client",
                "official-pils-client,gnunet-pils-host?/service",
                "gnunet-pils-host/service",
            ),
        ] {
            let boundary = facade::boundaries()
                .find(|rule| rule.selection.features == Features::Only(client))
                .ok_or_else(|| format!("missing public client policy: {client}"))?;
            let tree = cargo_tree(
                PackageSelection::new("gnunet", Features::Only(selection)),
                "all",
                NormalEdges::Runtime,
            )?;
            let error = Closure::parse(&tree, "gnunet")?
                .validate(&boundary, client)
                .err()
                .ok_or_else(|| format!("{client} accepted {violation}"))?;
            let message = error.to_string();
            if !message.contains(violation) || !message.contains("package path: gnunet ->") {
                return Err(format!("wrong client boundary failure: {message}").into());
            }
        }
        Ok(())
    }
}

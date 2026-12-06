//! A single root package and its features for an isolated Cargo invocation.

use std::fmt;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Features<'a> {
    Default,
    Add(&'a str),
    Only(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct PackageSelection<'a> {
    pub(crate) package: &'a str,
    pub(crate) features: Features<'a>,
}

impl<'a> PackageSelection<'a> {
    pub(crate) const fn new(package: &'a str, features: Features<'a>) -> Self {
        Self { package, features }
    }

    pub(crate) fn args(self) -> impl Iterator<Item = &'a str> {
        let (defaults, names) = match self.features {
            Features::Default => (true, ""),
            Features::Add(names) => (true, names),
            Features::Only(names) => (false, names),
        };
        ["--package", self.package]
            .into_iter()
            .chain((!defaults).then_some("--no-default-features"))
            .chain(
                (!names.is_empty())
                    .then_some(["--features", names])
                    .into_iter()
                    .flatten(),
            )
    }
}

impl fmt::Display for Features<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default | Self::Add("") => f.write_str("default features"),
            Self::Add(names) => write!(f, "default features plus {names}"),
            Self::Only("") => f.write_str("no default features"),
            Self::Only(names) => write!(f, "only {names}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_one_package_with_exactly_its_feature_mode() {
        let args = |features| {
            PackageSelection::new("app", features)
                .args()
                .collect::<Vec<_>>()
        };
        assert_eq!(args(Features::Default), ["--package", "app"]);
        assert_eq!(
            args(Features::Add("control")),
            ["--package", "app", "--features", "control"]
        );
        assert_eq!(
            args(Features::Only("")),
            ["--package", "app", "--no-default-features"]
        );
        assert_eq!(
            args(Features::Only("net,ipc")),
            [
                "--package",
                "app",
                "--no-default-features",
                "--features",
                "net,ipc"
            ]
        );
    }
}

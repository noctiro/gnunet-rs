//! Foreground node selections used by system image builds and their checks.

use crate::cargo_selection::{Features, PackageSelection};

pub(crate) const SMALL_LINUX_TARGET: &str = "armv7-unknown-linux-musleabi";
pub(crate) const IMAGE_NAT_HELPERS: [(&str, PackageSelection<'static>); 2] = [
    (
        "apps/gnunet-helper-nat-client",
        PackageSelection::new("gnunet-helper-nat-client", Features::Default),
    ),
    (
        "apps/gnunet-helper-nat-server",
        PackageSelection::new("gnunet-helper-nat-server", Features::Default),
    ),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NatHelpers {
    Omit,
    Include,
}

impl NatHelpers {
    pub(crate) const fn included(self) -> bool {
        matches!(self, Self::Include)
    }
}

pub(crate) const fn image_node(helpers: NatHelpers) -> PackageSelection<'static> {
    let features = match helpers {
        NatHelpers::Omit => "",
        NatHelpers::Include => "nat-reversal",
    };
    PackageSelection::new("gnunet-node", Features::Only(features))
}

pub(crate) fn image_products(
    helpers: NatHelpers,
) -> impl Iterator<Item = (&'static str, PackageSelection<'static>)> {
    std::iter::once(("apps/gnunet-node", image_node(helpers))).chain(
        IMAGE_NAT_HELPERS
            .into_iter()
            .filter(move |_| helpers.included()),
    )
}

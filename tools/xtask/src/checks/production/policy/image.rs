//! Image recipes select datagram DNS and run NAT discovery with optional helper supervision.

use super::{Platform, ProductionBoundary, TargetScope};
use crate::profiles::node::{NatHelpers, SMALL_LINUX_TARGET, image_node};

const STANDARD: TargetScope = TargetScope::Platforms(&[Platform::Android, Platform::OpenHarmony]);
const DISCOVERY: &[&str] = &["gnunet-nat-host/service", "gnunet-nat-host/stun"];
const WITHOUT_HELPERS: ProductionBoundary = ProductionBoundary::from_selection(
    image_node(NatHelpers::Omit),
    DISCOVERY,
    &[
        "gnunet-node-host/nat-reversal",
        "gnunet-nat-host/reversal",
        "gnunet-nat-helper-host",
        "gnunet-native/helper-runtime",
        "gnunet-native/raw-nat",
        "gnunet-system-dns",
        "tokio/process",
    ],
);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    WITHOUT_HELPERS.on(STANDARD),
    WITHOUT_HELPERS.on(TargetScope::Triple(SMALL_LINUX_TARGET)),
    ProductionBoundary::from_selection(
        image_node(NatHelpers::Include),
        &[
            "gnunet-nat-host/service",
            "gnunet-nat-host/stun",
            "gnunet-node-host/nat-reversal",
            "gnunet-nat-helper-host/supervisor",
            "tokio/process",
        ],
        &[
            "gnunet-nat-helper-host/execution",
            "gnunet-native/helper-runtime",
            "gnunet-native/raw-nat",
            "gnunet-system-dns",
        ],
    )
    .on(STANDARD),
];

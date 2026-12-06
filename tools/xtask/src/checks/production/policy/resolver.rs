//! The DNS authority determines whether the Resolver needs native callbacks or an NSS worker.

use super::{Platform, ProductionBoundary, TargetScope};

const RESOLVER: &str = "gnunet-resolver-host";
const NATIVE: &str = "gnunet-system-dns";
const NSS: TargetScope = TargetScope::Platforms(&[Platform::Linux, Platform::FreeBsd]);
const CALLBACKS: TargetScope = TargetScope::Platforms(&[Platform::Macos, Platform::Windows]);

pub(super) const BOUNDARIES: &[ProductionBoundary] = &[
    ProductionBoundary::new(RESOLVER, &[], &[NATIVE, "tokio/process"]).on(TargetScope::Combined),
    ProductionBoundary::new(RESOLVER, &[NATIVE, "tokio/process"], &[])
        .with_features("system-dns")
        .on(NSS),
    ProductionBoundary::new(RESOLVER, &[NATIVE], &["tokio/process"])
        .with_features("system-dns")
        .on(CALLBACKS),
    ProductionBoundary::new("gnunet-service-resolver", &[NATIVE], &[]).on(CALLBACKS),
    ProductionBoundary::new("gnunet-service-resolver", &[], &[NATIVE]).on(NSS),
    ProductionBoundary::new("gnunet-node", &["gnunet-node-host/system-dns", NATIVE], &[]),
    ProductionBoundary::new("gnunet-node-sdk", &[], &[NATIVE]).on(TargetScope::All),
    ProductionBoundary::new("gnunet", &[NATIVE], &[]).with_features("official-resolver"),
];

//! Publish the server's observed RECLAIM counters through the existing producer.
use gnunet_statistics_host::producer::{self, Configuration, Metric, Producer, Snapshot};
pub(super) use gnunet_statistics_host::{
    handle::Instance,
    producer::{Failure, Limits},
};
use gnunet_reclaim_host::server::{METRIC_NAMES, Metrics};

const COUNT: usize = METRIC_NAMES.len();
static METRICS: [Metric; COUNT] = [
    Metric::counter(METRIC_NAMES[0], true),
    Metric::counter(METRIC_NAMES[1], true),
    Metric::counter(METRIC_NAMES[2], true),
    Metric::counter(METRIC_NAMES[3], true),
];

pub(super) type Owner<'id> = Producer<'id, COUNT>;
pub(super) type Report = producer::Report<COUNT>;

pub(super) fn configuration(initial: Metrics, limits: Limits) -> Configuration<COUNT> {
    Configuration {
        subsystem: b"reclaim",
        metrics: &METRICS,
        initial: snapshot(initial),
        limits,
    }
}

pub(super) fn snapshot(metrics: Metrics) -> Snapshot<COUNT> {
    Snapshot::new(*metrics.values(), metrics.overflowed())
}

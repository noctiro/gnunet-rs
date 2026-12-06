//! Map REVOCATION observations to the official STATISTICS keys.
use gnunet_statistics_host::producer::{self, Metric, Producer, Snapshot};
use gnunet_revocation_host::server::{Metric as Observation, Metrics};

pub(super) use producer::{Failure, Limits, Progress, Value};

const COUNT: usize = Observation::COUNT;
static METRICS: [Metric; COUNT] = {
    let mut definitions = [definition(Observation::Connected); COUNT];
    let mut i = 0;
    while i < COUNT {
        let observation = Observation::ALL[i];
        assert!(observation.index() == i);
        definitions[i] = definition(observation);
        i += 1;
    }
    definitions
};

const fn definition(observation: Observation) -> Metric {
    match observation.decrement_of() {
        Some(positive) => Metric::counter_decrease(observation.key(), false, positive.index()),
        None => Metric::counter(observation.key(), false),
    }
}

pub(super) type Owner<'id> = Producer<'id, COUNT>;

pub(super) fn snapshot(metrics: Metrics) -> Snapshot<COUNT> {
    Snapshot::new(*metrics.values(), false)
}

pub(super) fn configuration(initial: Metrics, limits: Limits) -> producer::Configuration<COUNT> {
    producer::Configuration {
        subsystem: b"revocation",
        metrics: &METRICS,
        initial: snapshot(initial),
        limits,
    }
}

//! Wake targets and expiry rules for the original HTTP/3 request phases.
use gnunet_types::MonoInstant;
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(super) struct Bounds {
    pub(super) until: MonoInstant,
    pub(super) ordinary: Instant,
    pub(super) terminal: Instant,
}

#[derive(Clone, Copy)]
pub(super) enum Deadline {
    Work(Instant),
    EmptyResponse { wait: Instant, hard: Instant },
    FinishingResponse(Instant),
}

impl Deadline {
    pub(super) fn wake_at(self) -> Instant {
        match self {
            Self::Work(hard) | Self::FinishingResponse(hard) => hard,
            Self::EmptyResponse { wait, .. } => wait,
        }
    }

    pub(super) fn expired(self, native: Instant, now: MonoInstant, until: MonoInstant) -> bool {
        match self {
            Self::Work(hard) => native >= hard || now >= until,
            // Only the original logical clock can authorize a 204 after the wait.
            Self::EmptyResponse { wait, hard } => native >= hard || native >= wait && now < until,
            Self::FinishingResponse(hard) => native >= hard,
        }
    }
}

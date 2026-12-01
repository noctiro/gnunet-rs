//! One reusable timer for native and caller deadlines.
use std::{future::Future, pin::Pin, task::Context};
use tokio::time::{Instant, Sleep, sleep_until};

#[derive(Default)]
pub(super) struct Alarm {
    sleep: Option<Pin<Box<Sleep>>>,
    native: Option<Instant>,
}

impl Alarm {
    pub(super) fn native(&self) -> Option<Instant> {
        self.native
    }

    pub(super) fn poll_before_clock(&mut self, cx: &mut Context<'_>, native: Instant) {
        if let Some(sleep) = &mut self.sleep
            && sleep.deadline() <= native
            && (sleep.as_mut().poll(cx).is_pending() || sleep.deadline() == native)
        {
            // An earlier pending alarm already covers the native bound.
            return;
        }
        self.poll_at(cx, native);
    }

    pub(super) fn finish_turn(
        &mut self,
        cx: &mut Context<'_>,
        native: Instant,
        requested: Instant,
    ) {
        self.native = Some(native);
        self.poll_at(cx, native.min(requested));
    }

    pub(super) fn poll_at(&mut self, cx: &mut Context<'_>, target: Instant) {
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(sleep_until(target)));
        if sleep.deadline() != target {
            sleep.as_mut().reset(target);
        }
        let _ready = sleep.as_mut().poll(cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io, task::Waker, time::Duration};

    #[test]
    fn earlier_wait_covers_native_bound_until_it_elapses() -> io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        runtime.block_on(async {
            let mut alarm = Alarm::default();
            let mut cx = Context::from_waker(Waker::noop());
            let now = Instant::now();
            let native = now + Duration::from_secs(120);
            let wait = now + Duration::from_secs(60);
            let target = |alarm: &Alarm| alarm.sleep.as_ref().map(|sleep| sleep.deadline());

            alarm.finish_turn(&mut cx, native, wait);
            alarm.poll_before_clock(&mut cx, native);
            if target(&alarm) != Some(wait) {
                return Err(io::Error::other("a pending earlier wait was delayed"));
            }

            alarm.finish_turn(&mut cx, native, now - Duration::from_secs(1));
            alarm.poll_before_clock(&mut cx, native);
            if target(&alarm) != Some(native) {
                return Err(io::Error::other(
                    "an elapsed wait left the native bound unarmed",
                ));
            }

            let new_native = wait;
            alarm.finish_turn(&mut cx, new_native, native);
            if alarm.native() != Some(new_native) || target(&alarm) != Some(new_native) {
                return Err(io::Error::other(
                    "a new native deadline was not armed in its turn",
                ));
            }
            Ok(())
        })
    }
}

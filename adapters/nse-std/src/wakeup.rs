use gnunet_types::Error;
use std::{future::Future, pin::Pin, task::Context, time::Duration};
use tokio::time::{Instant, Sleep};

#[derive(Default)]
pub(super) struct Wakeup(Option<Pin<Box<Sleep>>>);

impl Wakeup {
    pub(super) fn clear(&mut self) {
        self.0 = None;
    }

    pub(super) fn arm(
        &mut self,
        cx: &mut Context<'_>,
        sampled_at: Instant,
        now: u64,
        alarm: Option<u64>,
        deadline: Option<Instant>,
    ) -> Result<(), Error> {
        let target = match alarm {
            Some(at) if at != u64::MAX => {
                let delay = Duration::from_micros(at.saturating_sub(now));
                let wake = sampled_at.checked_add(delay).ok_or(Error::Overflow)?;
                deadline.map_or(wake, |limit| limit.min(wake))
            }
            _ => match deadline {
                Some(limit) => limit,
                None => {
                    self.clear();
                    return Ok(());
                }
            },
        };
        let timer = self
            .0
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
        if timer.deadline() != target {
            timer.as_mut().reset(target);
        }
        if timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Error, Instant, Wakeup};
    use std::task::{Context, Waker};

    #[test]
    fn one_timer_tracks_clock_rollback_and_replaced_waits() -> Result<(), Box<dyn std::error::Error>>
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let _entered = runtime.enter();
        let mut wakeup = Wakeup::default();
        let mut cx = Context::from_waker(Waker::noop());
        let start = Instant::now();
        let limit = start + Duration::from_secs(3);
        wakeup.arm(&mut cx, start, 4_000_000, Some(5_000_000), Some(limit))?;
        let timer = wakeup.0.as_deref().ok_or(Error::NotReady)?;
        assert_eq!(timer.deadline(), start + Duration::from_secs(1));
        let original = std::ptr::from_ref(timer);
        for (now, alarm, wait, target) in [
            (0, Some(5_000_000), Some(limit), limit),
            (0, Some(5_000_000), None, start + Duration::from_secs(5)),
            (0, Some(u64::MAX), Some(limit), limit),
            (0, Some(5_000), None, start + Duration::from_millis(5)),
        ] {
            wakeup.arm(&mut cx, start, now, alarm, wait)?;
            let timer = wakeup.0.as_deref().ok_or(Error::NotReady)?;
            assert_eq!(std::ptr::from_ref(timer), original);
            assert_eq!(timer.deadline(), target);
        }
        wakeup.arm(&mut cx, start, 0, None, None)?;
        assert!(wakeup.0.is_none());
        Ok(())
    }
}

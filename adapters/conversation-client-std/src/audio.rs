use crate::Error;
use gnunet_types::Error as Fault;
use std::{
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

#[derive(Default)]
struct State {
    frames: usize,
    bytes: usize,
    waker: Option<Waker>,
}
pub(crate) struct Quota {
    state: Mutex<State>,
    frames: usize,
    bytes: usize,
}
impl Quota {
    pub fn new(frames: usize, bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            frames,
            bytes,
        })
    }
    pub fn snapshot(&self) -> Option<(usize, usize)> {
        self.state.lock().ok().map(|s| (s.frames, s.bytes))
    }
    pub fn poll_reserve(
        self: &Arc<Self>,
        cx: &mut Context<'_>,
        bytes: usize,
        line_room: usize,
    ) -> Poll<Result<Lease, Error>> {
        let limit = self.bytes.min(line_room);
        if bytes > limit {
            return Poll::Ready(Err(Fault::Capacity.into()));
        }
        // RawWaker clone/drop/wake may run caller code; none runs under quota lock.
        let candidate = cx.waker().clone();
        let mut old = None;
        let lease = {
            let mut s = self.state.lock().map_err(|_| Fault::Conflict)?;
            let total = s.bytes.checked_add(bytes).ok_or(Fault::Overflow)?;
            if s.frames >= self.frames || total > limit {
                if s.waker.as_ref().is_none_or(|w| !w.will_wake(&candidate)) {
                    old = s.waker.replace(candidate);
                }
                Poll::Pending
            } else {
                old = s.waker.take();
                s.frames += 1;
                s.bytes = total;
                Poll::Ready(Ok(Lease {
                    quota: self.clone(),
                    bytes,
                }))
            }
        };
        drop(old);
        lease
    }
}
pub(crate) struct Lease {
    quota: Arc<Quota>,
    bytes: usize,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let wake = if let Ok(mut s) = self.quota.state.lock() {
            s.frames -= 1;
            s.bytes -= self.bytes;
            s.waker.take()
        } else {
            None
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
    };

    #[derive(Default)]
    struct Wakes(AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn admission_accounts_for_the_frame_and_the_line_budget() -> Result<(), Error> {
        let quota = Quota::new(3, 160);
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut reserve = |line_room| quota.poll_reserve(&mut cx, 70, line_room);
        let Poll::Ready(first) = reserve(140) else {
            return Err(Fault::NotReady.into());
        };
        let first = first?;
        let Poll::Ready(second) = reserve(140) else {
            return Err(Fault::NotReady.into());
        };
        let second = second?;
        assert!(reserve(140).is_pending());
        assert_eq!(quota.snapshot(), Some((2, 140)));
        drop(first);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        let Poll::Ready(third) = reserve(140) else {
            return Err(Fault::NotReady.into());
        };
        drop((second, third?));
        assert_eq!(quota.snapshot(), Some((0, 0)));
        Ok(())
    }
}

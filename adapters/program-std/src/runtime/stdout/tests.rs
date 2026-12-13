use super::*;
use crate::shared_clock::SharedClock;
use gnunet_service_runtime::clock::{AbsoluteTime, SystemClock};
use std::{future::poll_fn, task::Waker};

fn record(limit: usize) -> Result<StdoutRecord, Failure> {
    let timeout = Duration::from_secs(30);
    StdoutRecord::new(
        "TEST",
        timeout,
        limit,
        Bounds::after(&SystemClock, timeout)?,
        Arc::new(SystemClock),
    )
}

struct ClockShift(Arc<SharedClock>);

impl Write for ClockShift {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.set_offset(60_000_000).map_err(io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.set_offset(60_000_000).map_err(io::Error::other)
    }
}

#[test]
fn late_native_returns_keep_actual_acceptance_and_phase() -> Result<(), Failure> {
    let mut task = Context::from_waker(Waker::noop());
    for (length, phase) in [(3, "post-write"), (0, "post-flush")] {
        let clock = Arc::new(SharedClock::native(1)?);
        let timeout = Duration::from_secs(30);
        let bounds = Bounds::after(clock.as_ref(), timeout)?;
        let mut output = StdoutRecord::new("TEST", timeout, 3, bounds, clock.clone())?;
        output.reserve(length)?;
        let Poll::Ready(Err(error)) = output.poll_to(&mut task, &mut ClockShift(clock)) else {
            return Err("late return was not reported".into());
        };
        assert_eq!(
            error.to_string(),
            format!(
                "TEST stdout {phase} guard failed after {length}/{length} bytes accepted: TEST original stdout/canonical deadline expired"
            )
        );
    }
    Ok(())
}

#[test]
fn short_write_retains_the_original_cursor_and_rejects_replacement() -> Result<(), Failure> {
    let mut output = record(513)?;
    assert!(output.reserve(514).is_err());
    output.reserve(513)?.fill(42);
    let mut task = Context::from_waker(Waker::noop());
    let mut bytes = Vec::new();
    assert!(matches!(
        output.poll_to(&mut task, &mut bytes),
        Poll::Ready(Ok(false))
    ));
    assert_eq!(bytes, [42; 512]);
    assert!(output.submit(|_| Ok(Vec::new())).is_err());
    assert!(output.reserve(1).is_err());
    assert_eq!(
        output.abandoned().ok_or("missing receipt")?.to_string(),
        "TEST stdout retirement failed after 512/513 bytes accepted: original output abandoned without extra IO"
    );
    assert!(matches!(
        output.poll_to(&mut task, &mut bytes),
        Poll::Ready(Ok(true))
    ));
    assert_eq!(bytes, [42; 513]);
    assert!(output.abandoned().is_none());
    assert!(!output.pending());
    assert!(output.submit(|_| Ok(Vec::with_capacity(514))).is_err());
    assert!(!output.pending());
    Ok(())
}

#[derive(Default)]
struct Sink {
    bytes: Vec<u8>,
    writes: usize,
    flushes: usize,
}

impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes += 1;
        match self.writes {
            1 => Err(io::ErrorKind::Interrupted.into()),
            2 => self.bytes.write(&bytes[..1]),
            3 => Err(io::ErrorKind::WouldBlock.into()),
            _ => self.bytes.write(bytes),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        match self.flushes {
            1 => Err(io::ErrorKind::WouldBlock.into()),
            2 => Ok(()),
            _ => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

#[test]
fn retries_only_the_unwritten_suffix_and_flushes_empty_records() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?
        .block_on(async {
            let mut output = record(8)?;
            let mut sink = Sink::default();
            output.submit(|_| Ok(b"abc".to_vec()))?;
            for complete in [false, false, true] {
                assert_eq!(
                    poll_fn(|task| output.poll_to(task, &mut sink)).await?,
                    complete
                );
            }
            assert_eq!(sink.bytes, b"abc");
            assert_eq!((sink.writes, sink.flushes), (4, 2));
            output.reserve(0)?;
            let error = poll_fn(|task| output.poll_to(task, &mut sink))
                .await
                .err()
                .ok_or("missing flush failure")?;
            assert!(
                error
                    .to_string()
                    .starts_with("TEST stdout flush failed after 0/0 bytes accepted:")
            );
            assert_eq!((sink.writes, sink.flushes), (4, 3));
            Ok(())
        })
}

#[test]
fn write_zero_and_expired_guards_leave_the_receipt_intact() -> Result<(), Failure> {
    let mut output = record(3)?;
    output.reserve(3)?.copy_from_slice(b"abc");
    let mut task = Context::from_waker(Waker::noop());
    let mut first = [0];
    assert!(matches!(
        output.poll_to(&mut task, &mut first.as_mut_slice()),
        Poll::Ready(Ok(false))
    ));
    assert_eq!(first, [b'a']);
    let Poll::Ready(Err(error)) = output.poll_to(&mut task, &mut [].as_mut_slice()) else {
        return Err("expected write zero".into());
    };
    assert!(
        error
            .to_string()
            .starts_with("TEST stdout write failed after 1/3 bytes accepted:")
    );
    assert_eq!(
        error
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .map(io::Error::kind),
        Some(io::ErrorKind::WriteZero)
    );
    output.original = Bounds::from_targets(AbsoluteTime::from_micros(0), output.original.hard())?;
    let mut bytes = Vec::new();
    for phase in ["canonical", "native"] {
        let Poll::Ready(Err(error)) = output.poll_to(&mut task, &mut bytes) else {
            return Err("expired record reached the sink".into());
        };
        assert_eq!(
            error.to_string(),
            format!(
                "TEST stdout guard failed after 1/3 bytes accepted: TEST original stdout/{phase} deadline expired"
            )
        );
        output.hard = Some(Instant::now());
    }
    assert!(bytes.is_empty());
    Ok(())
}

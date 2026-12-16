use crate::{Cause, Problem, descriptors::Descriptor, spool::Spool};
use std::{fmt, future::poll_fn, io, task::Poll};
mod output;
mod signals;
use signals::Signals;
pub(crate) const INPUT: usize = 4096;
const RETAINED: usize = INPUT + 8;
pub(crate) const OUTPUT: usize = RETAINED * 8 / 5 + 8;
pub(super) enum Mode {
    Encode,
    Decode,
}

struct Buffers {
    incoming: [u8; RETAINED],
    outgoing: [u8; OUTPUT],
}

#[derive(Debug, Default)]
struct Facts {
    input_bytes: u64,
    stdout_bytes: u64,
    spool_bytes: u64,
    input_eof: bool,
    validated: bool,
    output_complete: bool,
    spool_created: bool,
    spool_removed: bool,
    cancelled: Option<i32>,
}
#[derive(Debug)]
struct Failure {
    original: Option<Problem>,
    stdio: crate::descriptors::Closed,
    spool_cleanup: Option<io::Error>,
    retained_spool_directory: Option<std::path::PathBuf>,
    facts: Facts,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "original={:?}; stdio={:?}; spool cleanup={:?}; retained directory={:?}; actual facts={:?}",
            self.original,
            self.stdio,
            self.spool_cleanup,
            self.retained_spool_directory,
            self.facts
        )
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.original
            .as_ref()
            .map(|p| p as _)
            .or_else(|| self.spool_cleanup.as_ref().map(|p| p as _))
            .or_else(|| (!self.stdio.successful()).then_some(&self.stdio as _))
    }
}
fn count(counter: &mut u64, n: usize) -> Result<(), Problem> {
    *counter = counter
        .checked_add(u64::try_from(n).map_err(|e| Problem::new(1, e))?)
        .ok_or_else(|| Problem::message(1, "byte observation overflow"))?;
    Ok(())
}
async fn read(
    input: &mut Descriptor,
    signals: &mut Signals,
    facts: &mut Facts,
    bytes: &mut [u8],
) -> Result<usize, Problem> {
    poll_fn(|cx| {
        signals.check(cx, facts)?;
        match input.read(cx, bytes) {
            Poll::Ready(Ok(n)) => {
                count(&mut facts.input_bytes, n)?;
                facts.input_eof |= n == 0;
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(Problem::new(2, e))),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}
async fn convert(
    input: &mut Descriptor,
    incoming: &mut [u8; RETAINED],
    mut delivery: output::Output<'_>,
    signals: &mut Signals,
    facts: &mut Facts,
) -> Result<(), Problem> {
    let mut retained = 0;
    let unit = delivery.input_group();
    loop {
        let n = read(
            input,
            signals,
            facts,
            &mut incoming[retained..retained + INPUT],
        )
        .await?;
        let total = retained + n;
        let complete = if n == 0 { total } else { total / unit * unit };
        if complete != 0 {
            delivery.push(&incoming[..complete], signals, facts).await?;
        }
        if n == 0 {
            facts.validated = true;
            break;
        }
        incoming.copy_within(complete..total, 0);
        retained = total - complete;
        tokio::task::yield_now().await;
    }
    delivery.finish(signals, facts).await?;
    facts.output_complete = true;
    Ok(())
}
pub(super) fn run(mode: Mode) -> Result<(), Problem> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        // Only stdin, stdout, signals and runtime wakeups share this driver.
        // This caps the poll batch, not registrations or pending work.
        .max_io_events_per_tick(8)
        .enable_all()
        .build()
        .map_err(|e| Problem::new(1, e))?;
    // Keep the fixed scratch outside the futures moved through the runtime.
    let mut buffers = Buffers {
        incoming: [0; RETAINED],
        outgoing: [0; OUTPUT],
    };
    runtime.block_on(drive(mode, &mut buffers))
}

async fn drive(mode: Mode, buffers: &mut Buffers) -> Result<(), Problem> {
    let mut signals = Signals::new().map_err(|e| Problem::new(1, e))?;
    let (mut input, mut output) = Descriptor::pair().map_err(|e| Problem::new(1, e))?;
    let mut spool = None;
    let mut facts = Facts::default();
    let original = convert(
        &mut input,
        &mut buffers.incoming,
        output::Output::new(mode, &mut output, &mut spool, &mut buffers.outgoing),
        &mut signals,
        &mut facts,
    )
    .await
    .err();
    facts.spool_created |= spool.is_some();
    let mut retained_spool_directory = None;
    let spool_cleanup = if let Some(spool) = spool.as_mut() {
        let cleanup = spool.close().err();
        retained_spool_directory = spool.retained_path();
        facts.spool_removed = retained_spool_directory.is_none();
        cleanup
    } else {
        None
    };
    let stdio = crate::descriptors::close(input, output).await;
    if original.is_some() || spool_cleanup.is_some() || !stdio.successful() {
        let code = original.as_ref().map_or(6, |e| e.code);
        let cause: Cause = Box::new(Failure {
            original,
            stdio,
            spool_cleanup,
            retained_spool_directory,
            facts,
        });
        Err(Problem { code, cause })
    } else {
        Ok(())
    }
}

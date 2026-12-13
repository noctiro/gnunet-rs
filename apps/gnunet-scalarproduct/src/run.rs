//! Ordinary SCALARPRODUCT PROGRAM with one original computation/Resolver.
use crate::input::{Selection, Settings};
use gnunet_program_host::{
    broker::{Command, Session},
    program::Prepared,
    reporting::Reporter,
    shared_clock::SharedClock,
};
use gnunet_scalarproduct_client_host::{
    Bounds, Client, EndpointSource, Epoch, Loss, Progress, Receipt, ResponseStatus, Role,
};
use gnunet_service_startup::{ClientStartup, StopSignals};
use std::{
    future::{Future, poll_fn},
    io,
    task::Poll,
};
pub(super) type Failure = Box<dyn std::error::Error>;
#[derive(Debug)]
struct Failures {
    original: Option<Failure>,
    cleanup: Vec<Failure>,
    retirement: Option<Loss>,
    receipt: Option<Receipt>,
}
impl std::fmt::Display for Failures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(e) = &self.original {
            write!(f, "SCALARPRODUCT: {e}")?;
        }
        if let Some(loss) = &self.retirement {
            write!(f, "; original source cleanup: {loss}")?;
        }
        if let Some(receipt) = &self.receipt {
            write!(f, "; original input: {receipt:?}")?;
        }
        for e in &self.cleanup {
            write!(f, "; cleanup: {e}")?;
        }
        Ok(())
    }
}
impl std::error::Error for Failures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.cleanup.first().map(|e| e.as_ref()))
            .or_else(|| {
                self.retirement
                    .as_ref()
                    .map(|e| e as &dyn std::error::Error)
            })
    }
}
struct Native<'scope> {
    client: Client,
    closed: bool,
    reporter: &'scope Reporter,
    dropped: &'scope mut Option<Failure>,
}
impl Native<'_> {
    fn close(&mut self) -> Loss {
        self.closed = true;
        self.client.close()
    }
}
impl Drop for Native<'_> {
    fn drop(&mut self) {
        if !self.closed {
            let loss = self.client.close();
            self.reporter.debug(
                "scalarproduct.source.drop",
                format_args!("SCALARPRODUCT PROGRAM canceled original owner: {loss}"),
            );
            *self.dropped = Some(Box::new(loss));
        }
    }
}
/// Run through the actual prepared PROGRAM and its shared Resolver scheduler.
pub(super) async fn scheduled(
    prepared: Prepared,
    clock: SharedClock,
    settings: Settings,
    selection: Selection,
    reporter: &Reporter,
    startup: ClientStartup,
) -> Result<(), Failure> {
    if reporter.failed() {
        return Err("selected SCALARPRODUCT Logger failed".into());
    }
    let signals = StopSignals::for_client(startup.parent)?;
    Command {
        name: "SCALARPRODUCT",
        activity_site: "scalarproduct.resolver",
        drop_site: "scalarproduct.resolver.drop",
    }
    .run(
        prepared,
        clock,
        Default::default(),
        reporter,
        async move |session| run(session, settings, selection, reporter, signals).await,
    )
    .await
}
struct ComputationFailure {
    status: u32,
    range: i32,
    product: Vec<u8>,
    receipt: Receipt,
}
impl std::fmt::Debug for ComputationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComputationFailure")
            .field("status", &self.status)
            .field("range", &self.range)
            .field("product_bytes", &self.product.len())
            .field("receipt", &self.receipt)
            .finish()
    }
}
impl std::fmt::Display for ComputationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SCALARPRODUCT service status={} range={} original_MPI_bytes={} receipt={:?}",
            self.status,
            self.range,
            self.product.len(),
            self.receipt
        )
    }
}
impl std::error::Error for ComputationFailure {}
fn same(actual: &Epoch, expected: &Option<Epoch>) -> Result<(), Failure> {
    if expected.as_ref() != Some(actual) {
        return Err(
            "SCALARPRODUCT observation belongs to a different original physical source".into(),
        );
    }
    Ok(())
}
async fn run(
    session: Session<'_>,
    settings: Settings,
    selection: Selection,
    reporter: &Reporter,
    mut signals: StopSignals,
) -> Result<(), Failure> {
    let Session {
        live,
        clock,
        mut resolver,
        native_loss,
    } = session;
    let bounds = Bounds::after(clock.as_ref(), settings.total)?;
    let role = selection.role;
    let source = EndpointSource::live(
        live,
        role.service(),
        resolver.context()?.resolution_context(),
    );
    let mut native = Native {
        client: Client::new(source, role, selection.elements, settings.native, bounds)?,
        closed: false,
        reporter,
        dropped: native_loss,
    };
    let mut output = gnunet_program_host::runtime::StdoutRecord::new(
        "SCALARPRODUCT",
        settings.output,
        settings.max_output,
        bounds,
        clock,
    )?;
    let mut epoch = None;
    let mut cursor = false;
    let mut finished = false;
    let outcome: Result<(), Failure> = async {
        loop {
            enum Turn {
                Native(Progress),
                Output(bool),
                Activity,
            }
            let turn = poll_fn(|cx| -> Poll<Result<Turn, Failure>> {
                reporter.register(cx);
                if let Poll::Ready(result) = signals.poll_stop(cx) {
                    result?;
                    return Poll::Ready(Err(Box::new(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "SCALARPRODUCT canceled by original signal",
                    )) as Failure));
                }
                if !native.closed
                    && let Some(loss) = native.client.poll_native_guard(cx)
                {
                    return Poll::Ready(Ok(Turn::Native(Progress::Lost(loss))));
                }
                if reporter.failed() {
                    return Poll::Ready(Err("selected SCALARPRODUCT Logger failed".into()));
                }
                for offset in 0..2 {
                    if reporter.failed() {
                        return Poll::Ready(Err(
                            "selected SCALARPRODUCT Logger failed after source callback".into(),
                        ));
                    }
                    if (usize::from(cursor) + offset) % 2 == 0 {
                        let mut driving = std::pin::pin!(resolver.drive_waiting());
                        match driving.as_mut().poll(cx) {
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(Box::new(error) as Failure));
                            }
                            Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
                            Poll::Pending => {}
                        }
                    } else if output.pending() {
                        if let Poll::Ready(progress) = output.poll(cx) {
                            return Poll::Ready(progress.map(Turn::Output));
                        }
                    } else if !native.closed {
                        match native.client.poll_progress(cx) {
                            Poll::Ready(Ok(progress)) => {
                                return Poll::Ready(Ok(Turn::Native(progress)));
                            }
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(Box::new(error) as Failure));
                            }
                            Poll::Pending => {}
                        }
                    }
                }
                if finished && !output.pending() {
                    return Poll::Ready(Ok(Turn::Activity));
                }
                Poll::Pending
            })
            .await?;
            cursor = !cursor;
            match turn {
                Turn::Activity if finished => return Ok(()),
                Turn::Activity | Turn::Output(false) => {}
                Turn::Output(true) => return Ok(()),
                Turn::Native(Progress::Attached(attached)) => {
                    if epoch.is_some() {
                        return Err("SCALARPRODUCT source epoch was replaced".into());
                    }
                    epoch = Some(attached);
                }
                Turn::Native(Progress::Written { epoch: source, receipt, .. }) => {
                    same(&source, &epoch)?;
                    reporter.debug(
                        "scalarproduct.input.write",
                        format_args!("SCALARPRODUCT actual local input: {receipt:?}"),
                    );
                }
                Turn::Native(Progress::Activity) => {}
                Turn::Native(Progress::Retry(error)) => reporter.warning(
                    "scalarproduct.connect.retry",
                    format_args!("SCALARPRODUCT original unattached attempt: {error}"),
                ),
                Turn::Native(Progress::Lost(loss)) => {
                    native.closed = true;
                    return Err(Box::new(loss) as Failure);
                }
                Turn::Native(Progress::Result { response, receipt }) => {
                    native.closed = true;
                    same(
                        receipt.epoch.as_ref().ok_or("SCALARPRODUCT result has no original attached source")?,
                        &epoch,
                    )?;
                    if response.status != ResponseStatus::SUCCESS {
                        return Err(Box::new(ComputationFailure {
                            status: response.status.0,
                            range: response.range,
                            product: response.product,
                            receipt,
                        }) as Failure);
                    }
                    if !receipt.all_input_written {
                        return Err("SCALARPRODUCT success arrived without all original inputs wholly written".into());
                    }
                    reporter.debug(
                        "scalarproduct.result",
                        format_args!("SCALARPRODUCT actual result status={} range={} input={receipt:?}", response.status.0, response.range),
                    );
                    match role {
                        Role::Alice { .. } => {
                            output.submit(|limit| crate::output::result_line(&response, limit))?;
                        }
                        Role::Bob { .. } => {
                            reporter.message(
                                gnunet_program_host::policy::Level::INFO,
                                "scalarproduct.complete",
                                format_args!("SCALARPRODUCT responder session completed by actual service result"),
                            );
                            finished = true;
                        }
                    }
                }
            }
        }
    }.await;
    let retirement = if native.closed {
        None
    } else {
        Some(native.close())
    };
    let mut cleanup = Vec::<Failure>::new();
    if let Some(error) = output.abandoned() {
        cleanup.push(error);
    }
    if let Some(error) = resolver.retire() {
        cleanup.push(error);
    }
    match outcome {
        Ok(()) if cleanup.is_empty() && retirement.is_none() => Ok(()),
        outcome => Err(Box::new(Failures {
            original: outcome.err(),
            cleanup,
            retirement,
            receipt: Some(native.client.receipt()),
        })),
    }
}

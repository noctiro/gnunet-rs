//! Finite STORE, ITERATE and MONITOR observations through the native PEERSTORE client.
use gnunet_peerstore_client_host::{
    Cancel, Client, Command, EndpointSource, Filter, Instance, Limits, Outcome, Progress, Record,
    RecordPhase,
};
use std::{
    error::Error,
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};
use tokio::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const FIRST: &[u8] = &[0x00, 0xa5, 0xff, 0x0a];
const REPLACEMENT: &[u8] = &[0xff, 0x00, 0x32];

enum Action {
    Store,
    Read,
}

enum Phase {
    Store,
    ReadRow,
    WriteCredit,
    ReadEnd,
}

fn record(value: &'static [u8]) -> Record<'static> {
    Record {
        peer: [0x17; 32],
        expiry: u64::MAX,
        subsystem: Some(b"interop-peerstore"),
        key: Some(b"opaque"),
        value,
    }
}

fn filter(record: Record<'static>) -> Filter<'static> {
    Filter {
        peer: Some(record.peer),
        subsystem: record.subsystem,
        key: record.key,
    }
}

#[derive(Clone, Copy)]
struct Deadline {
    utc_micros: u64,
    native: Instant,
}

impl Deadline {
    fn new(endpoint: &EndpointSource) -> Result<Self> {
        let native = Instant::now() + Duration::from_secs(10);
        let utc_micros = endpoint
            .clock()
            .sample()?
            .now
            .as_micros()
            .checked_add(10_000_000)
            .ok_or("PEERSTORE absolute deadline overflow")?;
        Ok(Self { utc_micros, native })
    }
}

async fn observe(
    endpoint: EndpointSource,
    action: Action,
    record: Record<'static>,
    deadline: Deadline,
) -> Result<&'static [u8]> {
    let mut instance = Instance::new();
    let mut client = Client::new(&mut instance, endpoint, Limits::default())?;
    let (operation, mut phase) = match action {
        Action::Store => (client.store(record, 1, deadline.utc_micros)?, Phase::Store),
        Action::Read => (
            client.iterate(filter(record), deadline.utc_micros)?,
            Phase::ReadRow,
        ),
    };
    let result: &[u8] = loop {
        match client.drive(Some(deadline.native)).await? {
            Progress::Connected(_) | Progress::Activity { .. } => {}
            Progress::Written {
                operation: written,
                command: Command::Start,
                ..
            } if written == operation => {}
            Progress::Written {
                operation: written,
                command: Command::Next { limit: 1 },
                ..
            } if written == operation && matches!(phase, Phase::WriteCredit) => {
                phase = Phase::ReadEnd;
            }
            Progress::Record(row)
                if matches!(phase, Phase::ReadRow)
                    && row.operation() == operation
                    && row.phase() == RecordPhase::Iteration
                    && row.record()?.record == record =>
            {
                client.next(operation, 1)?;
                phase = Phase::WriteCredit;
            }
            Progress::Completed {
                operation: returned,
                outcome,
                ..
            } if returned == operation => match (phase, outcome) {
                (Phase::Store, Outcome::StoreResult(1)) => break b"STORE result=1\n",
                (Phase::ReadEnd, Outcome::IterationEnd(1)) => {
                    break b"READ records=1 matched=yes end=yes\n";
                }
                _ => return Err(format!("unexpected PEERSTORE outcome: {outcome:?}").into()),
            },
            Progress::Lost { cause, .. } => {
                return Err(format!("PEERSTORE connection lost: {cause:?}").into());
            }
            _ => {
                return Err(
                    "unexpected progress, record or deadline while observing PEERSTORE".into(),
                );
            }
        }
    };
    let _closed = client.close()?;
    Ok(result)
}

async fn monitor(endpoint: EndpointSource, deadline: Deadline) -> Result<&'static [u8]> {
    enum Snapshot {
        Record,
        Grant,
        Sync,
    }

    let store = endpoint.duplicate()?;
    let initial = record(FIRST);
    let replacement = record(REPLACEMENT);
    let mut instance = Instance::new();
    let mut client = Client::new_monitor(&mut instance, endpoint, Limits::default())?;
    let operation = client.monitor(filter(initial), true, deadline.utc_micros)?;
    let mut snapshot = Snapshot::Record;
    let epoch = loop {
        match client.drive(Some(deadline.native)).await? {
            Progress::Connected(_) | Progress::Activity { .. } => {}
            Progress::Written {
                operation: written,
                command: Command::Start,
                ..
            } if written == operation && matches!(snapshot, Snapshot::Record) => {}
            Progress::Record(row)
                if matches!(snapshot, Snapshot::Record)
                    && row.operation() == operation
                    && row.phase() == RecordPhase::Initial
                    && row.record()?.record == initial =>
            {
                client.next(operation, 1)?;
                snapshot = Snapshot::Grant;
            }
            Progress::Written {
                operation: written,
                command: Command::Next { limit: 1 },
                ..
            } if written == operation && matches!(snapshot, Snapshot::Grant) => {
                snapshot = Snapshot::Sync;
            }
            Progress::Sync {
                epoch,
                operation: synced,
            } if synced == operation && matches!(snapshot, Snapshot::Sync) => break epoch,
            _ => {
                return Err("unexpected PEERSTORE monitor progress before the initial SYNC".into());
            }
        }
    };
    // SYNC belongs to the original monitor; the commit runs on a separate MQ.
    observe(store, Action::Store, replacement, deadline).await?;
    loop {
        match client.drive(Some(deadline.native)).await? {
            Progress::Activity { .. } => {}
            Progress::Record(row)
                if row.operation() == operation
                    && row.epoch() == epoch
                    && row.phase() == RecordPhase::Live
                    && row.record()?.record == replacement =>
            {
                break;
            }
            _ => {
                return Err(
                    "expected one live replacement on the original PEERSTORE monitor".into(),
                );
            }
        }
    }
    if client.cancel(operation)? != Cancel::MonitorClosed || client.epoch().is_some() {
        return Err("PEERSTORE monitor did not retire its physical channel".into());
    }
    let _closed = client.close()?;
    Ok(b"MONITOR initial=1 sync=yes store=1 live=1 closed=yes\n")
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let endpoint = EndpointSource::unix(PathBuf::from(args.next().ok_or("expected Unix socket")?));
    let action = args.next();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let text = runtime.block_on(async {
        let deadline = Deadline::new(&endpoint)?;
        match action.as_deref().and_then(std::ffi::OsStr::to_str) {
            Some("monitor") if args.next().is_none() => monitor(endpoint, deadline).await,
            Some(action @ ("store" | "read")) => {
                let value = match args.next().as_deref().and_then(std::ffi::OsStr::to_str) {
                    Some("first") => FIRST,
                    Some("replacement") => REPLACEMENT,
                    _ => return Err("expected first or replacement".into()),
                };
                if args.next().is_some() {
                    return Err("unexpected arguments".into());
                }
                let action = if action == "store" {
                    Action::Store
                } else {
                    Action::Read
                };
                observe(endpoint, action, record(value), deadline).await
            }
            _ => Err("expected store|read first|replacement or monitor".into()),
        }
    })?;
    io::stdout().lock().write_all(text)?;
    Ok(())
}

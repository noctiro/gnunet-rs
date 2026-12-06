//! Source-bound native-driver observer for unchanged normal C CORE IPC profiles.
use gnunet_core_client_host::{
    ClassOrder, Client, Direction, EndpointSource, Inbound, Instance, Limits, Message, Monitor,
    MonitorEvent, MonitorProgress, OwnedTraffic, PeerId, Progress, SendOutcome,
};
use gnunet_wire::official::{
    Frame, HEADER_LEN,
    core::{FULL_OUTBOUND, HEADER_INBOUND, HEADER_OUTBOUND},
    message_type::{DUMMY, REQUEST_AGPL, TEST},
};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::time::Instant;

#[path = "native-core-probe/peer.rs"]
mod peer;

type Failure = Box<dyn Error + Send + Sync>;
const TEST_PAYLOAD: [u8; 4] = 1u32.to_be_bytes();
const INTEROP_PAYLOAD: [u8; 8] = *b"CORE\x00\x7f\x80\xff";
const PROBE_TIMEOUT: Duration = Duration::from_secs(6);
// Exercise partial reads and writes even for the four-byte wire header.
const IO_SLICE_BYTES: usize = 3;

fn client<'a>(
    path: &Path,
    instance: &'a mut Instance,
    options: u32,
    types: &'a [u16],
) -> Result<Client<'a, 8, 4>, Failure> {
    Ok(Client::new(
        instance,
        EndpointSource::unix(path.to_path_buf()),
        if cfg!(target_endian = "little") {
            ClassOrder::Little
        } else {
            ClassOrder::Big
        },
        options,
        types,
        Limits {
            sends: 4,
            io_slice_bytes: IO_SLICE_BYTES,
            ..Limits::default()
        },
    )?)
}

enum AppMode<'a> {
    SelfSend,
    Headers,
    Outbound,
    Reconnect,
    Interop {
        expected: PeerId,
        capture: Option<CaptureGate<'a>>,
    },
}

enum Checkpoint {
    Ready,
    Complete,
}

impl Checkpoint {
    fn write(&self, mut output: impl Write, identity: &str) -> io::Result<()> {
        match self {
            Self::Ready => writeln!(output, "READY {identity}"),
            Self::Complete => writeln!(output, "SELF {identity}\nSNAPSHOT_END"),
        }
    }

    const fn release(&self) -> u8 {
        match self {
            Self::Ready => b'S',
            Self::Complete => b'Q',
        }
    }
}

struct CaptureGate<'a> {
    input: File,
    identity: &'a str,
}

impl CaptureGate<'_> {
    fn wait(&mut self, checkpoint: Checkpoint) -> io::Result<()> {
        {
            let mut output = io::stdout().lock();
            checkpoint.write(&mut output, self.identity)?;
            output.flush()?;
        }
        // The supervisor owns the sole writer and bounds both checkpoints.
        // EOF cancels the probe before it can send or report success.
        let mut byte = [0];
        self.input.read_exact(&mut byte)?;
        if byte != [checkpoint.release()] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected CORE capture release",
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct AppObservation {
    ready: usize,
    sent: usize,
    received: usize,
    outbound: usize,
    inbound_header: usize,
    outbound_header: usize,
}

impl AppObservation {
    fn write_json(&self, mut output: impl Write) -> io::Result<()> {
        let Self {
            ready,
            sent,
            received,
            outbound,
            inbound_header,
            outbound_header,
        } = self;
        writeln!(
            output,
            "{{\"ready\":{ready},\"sent\":{sent},\"received\":{received},\"outbound\":{outbound},\"inbound_header\":{inbound_header},\"outbound_header\":{outbound_header}}}"
        )
    }
}

async fn app(
    path: &Path,
    mut mode: AppMode<'_>,
    deadline: Instant,
) -> Result<AppObservation, Failure> {
    let (options, registered_type, sent_type, payload): (_, _, _, &[u8]) = match mode {
        AppMode::Headers => (
            HEADER_INBOUND | HEADER_OUTBOUND,
            REQUEST_AGPL,
            TEST,
            &TEST_PAYLOAD,
        ),
        AppMode::Outbound => (FULL_OUTBOUND, TEST, TEST, &TEST_PAYLOAD),
        AppMode::Interop { .. } => (0, DUMMY, DUMMY, &INTEROP_PAYLOAD),
        AppMode::SelfSend | AppMode::Reconnect => (0, TEST, TEST, &TEST_PAYLOAD),
    };
    let mut encoded = [0; HEADER_LEN + INTEROP_PAYLOAD.len()];
    let size = Frame::new(sent_type, payload)?.encode(&mut encoded)?;
    let message = &encoded[..size];
    let types = [registered_type.value()];
    let rounds = if matches!(mode, AppMode::Reconnect) {
        2
    } else {
        1
    };
    let mut instance = Instance::new();
    let mut client = client(path, &mut instance, options, &types)?;
    let mut observed = AppObservation::default();
    let mut epoch = None;
    for round in 1..=rounds {
        let local = loop {
            match client.drive(Some(deadline)).await? {
                Progress::Inbound {
                    epoch: current,
                    event: Inbound::Ready { local, .. },
                } => {
                    if epoch == Some(current) {
                        return Err("reused epoch".into());
                    }
                    if let AppMode::Interop { expected, capture } = &mut mode {
                        if local.identity() != *expected {
                            return Err("unexpected CORE identity".into());
                        }
                        if let Some(capture) = capture {
                            capture.wait(Checkpoint::Ready)?;
                        }
                    }
                    epoch = Some(current);
                    observed.ready += 1;
                    break local;
                }
                Progress::Connected(_) | Progress::Activity { .. } | Progress::PeerLost { .. } => {}
                Progress::WaitDeadline => return Err("CORE initialization deadline expired".into()),
                _ => return Err("native init failed".into()),
            }
        };
        let source = Message::copy_from(message)?;
        let pointer = source.as_ref().as_ptr();
        let operation = client
            .send(local, 0, u64::MAX, source)
            .map_err(|r| r.reason)?;
        loop {
            match client.drive(Some(deadline)).await? {
                Progress::Finished(finished) => {
                    let (payload, completion) = finished.into_parts();
                    let peer = payload.peer();
                    let send = payload.send();
                    if peer != local
                        || send != operation
                        || completion.outcome != SendOutcome::Written
                        || completion.source.as_ref() != message
                        || completion.source.as_ref().as_ptr() != pointer
                        || observed.sent == round
                    {
                        return Err("wrong original completion".into());
                    }
                    observed.sent += 1;
                }
                Progress::Inbound {
                    event:
                        Inbound::Traffic {
                            peer,
                            connection,
                            direction,
                            traffic,
                        },
                    ..
                } => {
                    if peer != local.identity() || connection != Some(local) {
                        return Err("traffic peer authority".into());
                    }
                    match (direction, traffic) {
                        (Direction::Inbound, OwnedTraffic::Full(bytes)) => {
                            if bytes.as_ref() != message {
                                return Err("inbound bytes".into());
                            }
                            observed.received += 1;
                        }
                        (Direction::Outbound, OwnedTraffic::Full(bytes)) => {
                            if bytes.as_ref() != message {
                                return Err("outbound bytes".into());
                            }
                            observed.outbound += 1;
                        }
                        (Direction::Inbound, OwnedTraffic::Header(_)) => {
                            observed.inbound_header += 1;
                        }
                        (Direction::Outbound, OwnedTraffic::Header(_)) => {
                            observed.outbound_header += 1;
                        }
                    }
                }
                Progress::Activity { .. }
                | Progress::Inbound {
                    event: Inbound::SendReady { .. } | Inbound::IgnoredSelfNotification,
                    ..
                } => {}
                Progress::WaitDeadline => return Err("CORE self delivery deadline expired".into()),
                _ => return Err("native application failed".into()),
            }
            if observed.sent == round
                && match mode {
                    AppMode::Headers => {
                        observed.inbound_header == round && observed.outbound_header == round
                    }
                    AppMode::Outbound => observed.received == round && observed.outbound == round,
                    _ => observed.received == round,
                }
            {
                break;
            }
        }
        if round < rounds {
            let _retired = client.reconnect()?;
        }
    }
    if let AppMode::Interop {
        capture: Some(capture),
        ..
    } = &mut mode
    {
        monitor(path, deadline, Some(capture)).await?;
    }
    let _closed = client.close()?;
    // A closed client drains only owned state and never waits for another peer.
    loop {
        match client.drive(Some(deadline)).await? {
            Progress::Closed => return Ok(observed),
            Progress::PeerLost { .. } => {}
            _ => return Err("unexpected CORE closure event".into()),
        }
    }
}

async fn monitor(
    path: &Path,
    deadline: Instant,
    capture: Option<&mut CaptureGate<'_>>,
) -> Result<usize, Failure> {
    let mut instance = Instance::new();
    let mut monitor = Monitor::new(
        &mut instance,
        EndpointSource::unix(path.to_path_buf()),
        Limits {
            io_slice_bytes: IO_SLICE_BYTES,
            ..Limits::default()
        },
    )?;
    let mut updates = 0;
    loop {
        match monitor.drive(Some(deadline)).await? {
            MonitorProgress::Inbound {
                event: MonitorEvent::SnapshotFinished,
                ..
            } => break,
            MonitorProgress::Inbound {
                event: MonitorEvent::Update { .. },
                ..
            } => updates += 1,
            MonitorProgress::Connected(_) | MonitorProgress::Activity { .. } => {}
            MonitorProgress::WaitDeadline => return Err("CORE snapshot deadline expired".into()),
            _ => return Err("native monitor failed".into()),
        }
    }
    if let Some(capture) = capture {
        if updates != 0 {
            return Err("expected an empty CORE snapshot".into());
        }
        capture.wait(Checkpoint::Complete)?;
    }
    let _closed = monitor.close()?;
    Ok(updates)
}

fn peer_from_hex(hex: &str) -> Result<PeerId, Failure> {
    let mut peer = [0; 32];
    let (pairs, trailing) = hex.as_bytes().as_chunks::<2>();
    if pairs.len() != peer.len() || !trailing.is_empty() {
        return Err("expected a 64-digit lowercase hexadecimal CORE identity".into());
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err("expected a 64-digit lowercase hexadecimal CORE identity"),
    };
    for (&[high, low], byte) in pairs.iter().zip(&mut peer) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    if peer == [0; 32] {
        return Err("expected a nonzero CORE identity".into());
    }
    Ok(PeerId(peer))
}

fn main() -> Result<(), Failure> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("mode")?;
    let path = PathBuf::from(args.next().ok_or("socket path")?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        match mode.as_str() {
            "probe-monitor" => {
                let updates = monitor(&path, deadline, None).await?;
                writeln!(
                    io::stdout().lock(),
                    "{{\"monitor_request\":1,\"updates\":{updates},\"snapshot\":1}}"
                )?;
            }
            "probe-peer" => {
                let local = args.next().ok_or("expected local CORE identity")?;
                let remote = args.next().ok_or("expected remote CORE identity")?;
                let role = args.next().ok_or("expected CORE probe role a or b")?;
                let gate = args.next();
                if args.next().is_some() {
                    return Err(
                        "expected local and remote identities, role and optional gate".into(),
                    );
                }
                peer::run(&path, &local, &remote, &role, gate.as_deref()).await?;
            }
            "probe-interop" => {
                let expected = args.next().ok_or("expected peer identity")?;
                let gate = args.next();
                if args.next().is_some() {
                    return Err("expected a CORE peer identity and optional capture pipe".into());
                }
                let peer = peer_from_hex(&expected)?;
                let capture = gate.map(File::open).transpose()?.map(|input| CaptureGate {
                    input,
                    identity: &expected,
                });
                let capturing = capture.is_some();
                app(
                    &path,
                    AppMode::Interop {
                        expected: peer,
                        capture,
                    },
                    deadline,
                )
                .await?;
                if !capturing {
                    if monitor(&path, deadline, None).await? != 0 {
                        return Err("expected an empty CORE snapshot".into());
                    }
                    Checkpoint::Complete.write(io::stdout().lock(), &expected)?;
                }
            }
            _ => {
                let mode = match mode.as_str() {
                    "probe-headers" => AppMode::Headers,
                    "probe-outbound" => AppMode::Outbound,
                    "probe-reconnect" => AppMode::Reconnect,
                    _ => AppMode::SelfSend,
                };
                app(&path, mode, deadline)
                    .await?
                    .write_json(io::stdout().lock())?;
            }
        }
        Ok(())
    })
}

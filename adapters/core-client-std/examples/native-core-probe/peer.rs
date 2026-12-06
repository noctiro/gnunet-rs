//! Observe both directions of a two-node exchange through the public CORE IPC.
use super::{Failure, client, peer_from_hex};
use gnunet_core_client_host::{
    Direction, Inbound, Instance, Message, OwnedTraffic, Progress, SendOutcome,
};
use gnunet_wire::official::{Frame, HEADER_LEN, message_type::DUMMY};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
    time::Duration,
};
use tokio::time::Instant;

const PAYLOADS: [[u8; 16]; 2] = [
    *b"CORE peer A\0\x01\x7f\x80\xff",
    *b"CORE peer B\0\x02\x7f\x81\xfe",
];
const TIMEOUT: Duration = Duration::from_secs(30);

pub(super) async fn run(
    path: &Path,
    local: &str,
    remote: &str,
    role: &str,
    gate: Option<&str>,
) -> Result<(), Failure> {
    let (local_id, remote_id) = (peer_from_hex(local)?, peer_from_hex(remote)?);
    if local_id == remote_id {
        return Err("peer exchange requires two distinct identities".into());
    }
    let (outgoing, incoming) = match role {
        "a" => (&PAYLOADS[0], &PAYLOADS[1]),
        "b" => (&PAYLOADS[1], &PAYLOADS[0]),
        _ => return Err("expected CORE probe role a or b".into()),
    };
    let mut gate = gate.map(File::open).transpose()?;
    let deadline = Instant::now() + TIMEOUT;
    let types = [DUMMY.value()];
    let mut instance = Instance::new();
    let mut client = client(path, &mut instance, 0, &types)?;
    let mut epoch = None;
    let peer = loop {
        match client.drive(Some(deadline)).await? {
            Progress::Inbound {
                epoch: source,
                event: Inbound::Ready { local, .. },
            } if epoch.is_none() && local.identity() == local_id => epoch = Some(source),
            Progress::Inbound {
                epoch: source,
                event: Inbound::Connected(peer),
            } if epoch == Some(source) && peer.identity() == remote_id => break peer,
            Progress::Connected(_)
            | Progress::Activity { .. }
            | Progress::Inbound {
                event: Inbound::IgnoredSelfNotification,
                ..
            } => {}
            Progress::WaitDeadline => {
                return Err("expected remote CORE peer did not connect".into());
            }
            _ => return Err("unexpected CORE event before remote peer connected".into()),
        }
    };
    let mut encoded = [0; HEADER_LEN + PAYLOADS[0].len()];
    Frame::new(DUMMY, outgoing)?.encode(&mut encoded)?;
    let operation = client
        .send(peer, 0, u64::MAX, Message::copy_from(&encoded)?)
        .map_err(|rejected| rejected.reason)?;

    let (mut written, mut received) = (false, false);
    while !written || !received {
        match client.drive(Some(deadline)).await? {
            Progress::Finished(finished) => {
                let (original, completion) = finished.into_parts();
                if written
                    || original.peer() != peer
                    || original.send() != operation
                    || completion.outcome != SendOutcome::Written
                    || completion.source.as_ref() != encoded
                {
                    return Err("wrong original CORE send completion".into());
                }
                written = true;
            }
            Progress::Inbound {
                epoch: source,
                event:
                    Inbound::Traffic {
                        peer: sender,
                        connection: Some(connection),
                        direction: Direction::Inbound,
                        traffic: OwnedTraffic::Full(message),
                    },
            } => {
                let frame = Frame::decode(message.as_ref())?;
                if received
                    || epoch != Some(source)
                    || sender != remote_id
                    || connection != peer
                    || frame.header().message_type() != DUMMY
                    || frame.payload() != incoming
                {
                    return Err(
                        "CORE receive does not match the original remote peer and payload".into(),
                    );
                }
                received = true;
            }
            Progress::Activity { .. }
            | Progress::Inbound {
                event: Inbound::SendReady { .. } | Inbound::IgnoredSelfNotification,
                ..
            } => {}
            Progress::WaitDeadline => return Err("CORE peer exchange timed out".into()),
            _ => return Err("unexpected CORE event during peer exchange".into()),
        }
    }
    {
        let mut output = io::stdout().lock();
        writeln!(output, "PEER {remote} SEND_WRITTEN RECEIVE_MATCHED")?;
        output.flush()?;
    }
    // A supervisor can keep the IPC client alive until the opposite receiver
    // has also reported delivery. The supervisor owns and bounds this gate.
    if let Some(gate) = &mut gate {
        let mut release = [0];
        gate.read_exact(&mut release)?;
        if release != *b"Q" {
            return Err("unexpected CORE peer probe release".into());
        }
    }
    let _closed = client.close()?;
    Ok(())
}

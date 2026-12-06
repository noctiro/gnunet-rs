//! Official RPS view and sampler delivery over private Unix IPC.
#![cfg(unix)]

use gnunet_rps_client_host::{
    Bounds, Cause, Client, ClientResponse, EndpointSource, Error, Limits, Progress, Query,
    ReplyCountProfile,
};
use gnunet_wire::official::rps::ClientRequest;
use std::{error::Error as StdError, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    runtime::Builder,
};

type Failure = Box<dyn StdError + Send + Sync>;
const PROFILE: ReplyCountProfile = ReplyCountProfile::CNativeBig;

fn encode(response: ClientResponse<'_>) -> Result<Vec<u8>, Failure> {
    let mut frame = vec![0; response.encoded_len()?];
    response.encode(&mut frame, PROFILE)?;
    Ok(frame)
}

async fn exchange(
    query: Query<'_>,
    request: ClientRequest<'static>,
    frames: Vec<Vec<u8>>,
) -> Result<Vec<Progress>, Failure> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let socket = directory.path().join("rps.sock");
    let listener = UnixListener::bind(&socket)?;
    let source = EndpointSource::unix(socket);
    let lifetime = Duration::from_secs(5);
    let bounds = Bounds::after(source.clock().as_ref(), lifetime)?;
    let limits = Limits {
        reply_profile: PROFILE,
        ..Limits::default()
    };
    let mut client = Client::new(source, query, limits, bounds)?;
    let actor = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut actual = vec![0; request.encoded_len()?];
        stream.read_exact(&mut actual).await?;
        assert_eq!(ClientRequest::decode(&actual)?, request);
        for frame in frames {
            stream.write_all(&frame).await?;
        }
        Ok::<(), Failure>(())
    });
    let mut events = Vec::new();
    loop {
        let event = client.progress().await?;
        if matches!(event, Progress::Record(_) | Progress::Sample { .. }) {
            events.push(event);
        } else if matches!(event, Progress::Complete { .. } | Progress::Lost(_)) {
            events.push(event);
            break;
        }
    }
    tokio::time::timeout(lifetime, actor).await???;
    Ok(events)
}

#[test]
fn view_record_borrows_peers_from_the_exact_frame() -> Result<(), Failure> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let peers = [[0x71; 32]; 256];
            let id = [9, 8, 7, 6];
            let view = ClientResponse::View { id, peers: &peers };
            let frame = encode(view)?;
            let events = exchange(
                Query::View { updates: 1 },
                ClientRequest::ViewRequest { updates: 1 },
                vec![frame.clone()],
            )
            .await?;
            let [
                Progress::Record(record),
                Progress::Complete { records: 1, .. },
            ] = events.as_slice()
            else {
                return Err("finite view did not deliver its record and local completion".into());
            };
            assert_eq!(record.bytes(), frame);
            assert_eq!(record.response(), view);
            let tail = &record.bytes()[frame.len() - size_of_val(&peers)..];
            assert_eq!(
                record.response().peers().as_flattened().as_ptr(),
                tail.as_ptr()
            );
            Ok(())
        })
}

#[test]
fn sampler_finishes_the_batch_and_refuses_the_wrong_mode() -> Result<(), Failure> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let empty = encode(ClientResponse::Stream { peers: &[] })?;
            let peers = [[1; 32], [2; 32], [3; 32]];
            let batch = encode(ClientResponse::Stream { peers: &peers })?;
            let events = exchange(
                Query::Sample { count: 1 },
                ClientRequest::StreamRequest,
                vec![empty, batch],
            )
            .await?;
            let [
                Progress::Sample {
                    ordinal: 1, info, ..
                },
                Progress::Complete { records: 2, .. },
            ] = events.as_slice()
            else {
                return Err("sampler did not count exactly the empty and populated batches".into());
            };
            assert_eq!(info.observed, 3);
            assert!(peers.contains(&info.peer));

            let wrong = encode(ClientResponse::View {
                id: [0; 4],
                peers: &peers,
            })?;
            let length = wrong.len();
            let events = exchange(
                Query::Sample { count: 1 },
                ClientRequest::StreamRequest,
                vec![wrong],
            )
            .await?;
            let [Progress::Lost(loss)] = events.as_slice() else {
                return Err("wrong-mode frame appeared as a sampler observation".into());
            };
            assert!(matches!(
                loss.cause,
                Cause::Failure(Error::Fault(gnunet_types::Error::Malformed))
            ));
            assert_eq!(loss.records, 0);
            assert_eq!(loss.partial_input, length);
            Ok(())
        })
}

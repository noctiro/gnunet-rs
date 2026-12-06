use super::{Action, Client, EndpointSource, Event, Failure, Get, Ignored, Instance, Limits};
use crate::{LossCause, Progress, ProtocolError, ReadStep, ipc};
use gnunet_wire::official::{AbsoluteTime, HEADER_LEN, dht::Path};
use std::{future::poll_fn, io, path::PathBuf, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixListener,
    time::timeout,
};

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

async fn next<'a>(client: &mut Client<'a>) -> Result<Progress<'a>, Failure> {
    loop {
        let progress = client.drive(None).await?;
        if !matches!(progress, Progress::Activity { .. }) {
            return Ok(progress);
        }
    }
}

async fn read_original(client: &mut Client<'_>) -> Result<*const u8, Failure> {
    let framed = client.physical.framed.as_mut().ok_or("no receive cursor")?;
    let mut partial_body = false;
    loop {
        match poll_fn(|cx| framed.poll_read(cx)).await? {
            ReadStep::Progress { complete: true, .. } => {
                assert!(partial_body);
                return Ok(framed.frame().ok_or("lost complete result")?.as_ptr());
            }
            ReadStep::Progress { .. } => {
                partial_body |= framed.read_progress_bytes() > HEADER_LEN;
            }
            ReadStep::Eof => return Err("result truncated".into()),
        }
    }
}

#[test]
fn fragmented_results_transfer_exact_receive_allocations() -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    for payload_bytes in [1024, 8 * 1024] {
        runtime.block_on(timeout(
            Duration::from_secs(5),
            transfer_fragmented_result(payload_bytes),
        ))??;
    }
    Ok(())
}

async fn transfer_fragmented_result(payload_bytes: usize) -> Result<(), Failure> {
    let path = std::env::temp_dir().join(format!(
        "gnrs-dht-rx-{}-{payload_bytes}.sock",
        std::process::id()
    ));
    let listener = UnixListener::bind(&path)?;
    let socket = Socket(path);
    let mut instance = Instance::new();
    let mut client = Client::new(
        &mut instance,
        EndpointSource::unix(socket.0.clone()),
        Limits {
            io_slice_bytes: 701,
            ..Limits::default()
        },
    )?;
    let key = [7; 64];
    let get = client.get(Get {
        key: &key,
        block_type: 8,
        options: 0,
        replication: 1,
        extended_query: &[],
    })?;
    let Progress::Connected(epoch) = next(&mut client).await? else {
        return Err("expected the original connection".into());
    };
    let (mut service, _) = listener.accept().await?;
    assert!(matches!(
        next(&mut client).await?,
        Progress::Written { action: Action::Get(id), .. } if id == get
    ));
    let mut request = [0; ipc::GET_FIXED_LEN];
    service.read_exact(&mut request).await?;
    let ipc::Request::Get(request) = ipc::Request::decode(&request)? else {
        return Err("expected the original GET".into());
    };

    let payload = vec![0x5a; payload_bytes];
    let result = ipc::ResultMessage {
        block_type: request.block_type,
        options: 0,
        put_path: Path::empty(),
        get_path: Path::empty(),
        id: request.id,
        expiration: AbsoluteTime::NEVER,
        key: request.key,
        truncated_peer: None,
        payload: &payload,
    };
    let mut wire = vec![0; result.encoded_len()?];
    let mut ignored = vec![0; wire.len()];
    result.encode(&mut wire)?;
    ipc::ResultMessage {
        id: ipc::RequestId([0xff; 8]),
        ..result
    }
    .encode(&mut ignored)?;
    let mut unsupported = [0; HEADER_LEN];
    ipc::encode_hello(None, true, &mut unsupported)?;
    let writer = tokio::spawn(async move {
        service.write_all(&ignored).await?;
        service.write_all(&wire).await?;
        service.write_all(&unsupported).await?;
        Ok::<_, io::Error>(wire)
    });
    let Progress::Inbound(unmatched) = next(&mut client).await? else {
        return Err("expected an ignored result on the same connection".into());
    };
    assert!(matches!(unmatched.event(), Event::Ignored(Ignored::Result)));
    assert_eq!(unmatched.retained_bytes(), 0);

    let original = read_original(&mut client).await?;
    let Progress::Inbound(received) = next(&mut client).await? else {
        return Err("expected the retained result".into());
    };
    assert_eq!(received.epoch(), epoch);
    assert!(matches!(
        received.event(),
        Event::Result { get: id, duplicate: false, remembered: true } if *id == get
    ));
    let frame = received.into_frame();
    assert_eq!(frame.bytes().as_ptr(), original);
    assert_eq!(frame.bytes(), writer.await??);
    assert_eq!(frame.retained_bytes(), frame.len());
    assert!(matches!(
        next(&mut client).await?,
        Progress::Lost { epoch: retired, cause: LossCause::Protocol(ProtocolError::Unsupported), .. }
            if retired == epoch
    ));
    Ok(())
}

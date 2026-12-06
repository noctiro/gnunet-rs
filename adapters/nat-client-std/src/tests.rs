use super::*;
use std::path::PathBuf;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

type Failure = Box<dyn std::error::Error>;

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), test).await? })
}

fn listen(name: &str) -> Result<(UnixListener, Socket, EndpointSource, u64), Failure> {
    let path = std::env::temp_dir().join(format!("gnrs-nat-{name}-{}.sock", std::process::id()));
    let listener = UnixListener::bind(&path)?;
    let source = EndpointSource::unix(path.clone());
    let deadline = source.clock().sample()?.now.as_micros() + 5_000_000;
    Ok((listener, Socket(path), source, deadline))
}

async fn read_frame(peer: &mut UnixStream) -> Result<Vec<u8>, Failure> {
    let size = peer.read_u16().await?;
    let mut bytes = vec![0; usize::from(size)];
    bytes
        .get_mut(..2)
        .ok_or("short frame")?
        .copy_from_slice(&size.to_be_bytes());
    peer.read_exact(&mut bytes[2..]).await?;
    Ok(bytes)
}

#[test]
fn retains_initial_bytes_and_accepts_a_large_fragmented_result() -> Result<(), Failure> {
    run(async {
        let (listener, _socket, source, until) = listen("auto")?;
        let instance = Instance::new();
        let configuration = b"[NAT]\nENABLE_UPNP = NO\n";
        let mut query = AutoQuery::new(
            &instance,
            source,
            configuration,
            Deadlines {
                send_until: until,
                first_input_until: None,
                until,
            },
            Limits {
                io_slice_bytes: 701,
                ..Limits::default()
            },
        )?;

        let expected_request = query.request_bytes().to_vec();
        assert_eq!(
            auto_ipc::Request::decode(&expected_request)?.configuration,
            configuration
        );
        loop {
            match query.drive(None).await? {
                AutoProgress::Written(..) => break,
                AutoProgress::Connected(..)
                | AutoProgress::Queued(..)
                | AutoProgress::Activity { .. } => {}
                progress => {
                    return Err(format!("query ended before writing: {progress:?}").into());
                }
            }
        }
        let (mut peer, _) = listener.accept().await?;
        assert_eq!(read_frame(&mut peer).await?, expected_request);

        let configuration_diff = vec![b'#'; 8 * 1024];
        let response = auto_ipc::Response {
            status: auto_ipc::Status::SUCCESS,
            nat_type: auto_ipc::NatType::UNCLASSIFIED,
            configuration_diff: &configuration_diff,
        };
        let mut bytes = vec![0; response.encoded_len()?];
        response.encode(&mut bytes)?;
        let writer = tokio::spawn(async move {
            peer.write_all(&bytes).await?;
            Ok::<_, stdio::Error>((peer, bytes))
        });
        loop {
            match query.drive(None).await? {
                AutoProgress::ResultReady(..) => break,
                AutoProgress::Activity { .. } => {}
                progress => {
                    return Err(format!("query ended without its reply: {progress:?}").into());
                }
            }
        }
        let (mut peer, bytes) = writer.await??;
        let result = query.take_result().ok_or("missing result")?;
        assert_eq!(result.bytes(), bytes);
        assert_eq!(query.request_bytes(), expected_request);
        assert_eq!(peer.read(&mut [0]).await?, 0);
        Ok(())
    })
}

#[test]
fn registration_charges_one_initial_frame_through_the_source_lifetime() -> Result<(), Failure> {
    run(async {
        let (listener, _socket, source, until) = listen("register")?;
        let instance = Instance::new();
        let profile = native_profile()?;
        let mut registration = Registration::new(
            &instance,
            source,
            RegistrationRequest {
                flags: 0,
                protocol: 17,
                addresses: ipc::Addresses::decode(&[], 0, profile)?,
                section: b"test",
            },
            Profiles::same(profile),
            Deadlines {
                send_until: until,
                first_input_until: None,
                until,
            },
            Limits {
                source_bytes: 27,
                ..Limits::default()
            },
        )?;
        let initial = registration.registration_bytes().to_vec();
        let follow_up = ipc::Request::AddGlobal { address: b"127\0" };
        let mut expected = [0; 12];
        follow_up.encode(profile, &mut expected)?;

        loop {
            match registration.drive(None).await? {
                Progress::Written(.., Command::Register, _) => break,
                Progress::Connected(..) | Progress::Queued(..) | Progress::Activity { .. } => {}
                progress => {
                    return Err(format!("registration ended before writing: {progress:?}").into());
                }
            }
        }
        let (mut peer, _) = listener.accept().await?;
        assert_eq!(read_frame(&mut peer).await?, initial);
        assert_eq!(initial.len() + expected.len(), 27);
        let follow_up_id = registration.submit(follow_up, until)?;
        assert!(matches!(
            registration.submit(follow_up, until),
            Err(Error::Protocol(Fault::Capacity))
        ));
        loop {
            match registration.drive(None).await? {
                Progress::Written(_, _, id, Command::AddGlobal, _) if id == follow_up_id => break,
                Progress::Queued(..) | Progress::Activity { .. } => {}
                progress => {
                    return Err(format!("follow-up ended before writing: {progress:?}").into());
                }
            }
        }
        assert_eq!(read_frame(&mut peer).await?, expected);
        registration.submit(follow_up, until)?;
        registration.close().ok_or("missing closure")?;
        assert_eq!(registration.registration_bytes(), initial);
        assert_eq!(peer.read(&mut [0]).await?, 0);
        Ok(())
    })
}

#[test]
fn native_guard_reports_the_original_expired_registration_once() -> Result<(), Failure> {
    run(async {
        // A guard only observes existing deadlines; ordinary polling opens the socket.
        let source = EndpointSource::unix(std::env::temp_dir().join("gnrs-nat-guard-unused.sock"));
        let until = source.clock().sample()?.now.as_micros() + 5_000_000;
        let instance = Instance::new();
        let profile = native_profile()?;
        let mut registration = Registration::new(
            &instance,
            source,
            RegistrationRequest {
                flags: 0,
                protocol: 17,
                addresses: ipc::Addresses::decode(&[], 0, profile)?,
                section: b"test",
            },
            Profiles::same(profile),
            Deadlines {
                send_until: until,
                first_input_until: None,
                until: u64::MAX,
            },
            Limits {
                write_lifetime: Duration::from_millis(20),
                ..Limits::default()
            },
        )?;
        let elapsed_wait = tokio::time::Instant::now();
        let NativeRetirement::Ended(end) =
            poll_fn(|cx| registration.poll_native_guard(cx, Some(elapsed_wait))).await
        else {
            return Err("unwritten REGISTER must retire the entire source".into());
        };
        assert!(matches!(end.source.cause, Cause::WriteDeadline));
        assert_eq!(end.source.session, registration.session());
        assert_eq!(end.source.trigger, Some(registration.initial_write()));
        assert!(end.source.epoch.is_none());
        assert_eq!(end.source.initial, Submission::Unsent);
        assert!(matches!(registration.drive(None).await?, Progress::Closed));
        Ok(())
    })
}

use super::*;
use crate::startup::Settings;
use gnunet_block::{BlockType, plugins::Plugin};
use gnunet_config::Configuration;

const KEY: [u8; 64] = [0x65; 64];
const KIND: u32 = BlockType::TEST.0;

fn server<'id>(instances: &'id mut Instances, settings: &Settings) -> TestResult<Server<'id>> {
    model_server_with_constructor(
        instances,
        None,
        |_| {},
        |instances, ports, limits, mut blocks| {
            blocks.plugins.push(Plugin::Test);
            Server::configured(
                instances,
                ports,
                limits,
                blocks,
                &SocketPolicy::default(),
                &settings.cache,
                Default::default(),
            )
        },
    )
}

async fn cache_step(server: &mut Server<'_>) -> TestResult {
    let anchor = server.anchor()?;
    match poll_fn(|cx| server.poll_cache(cx, anchor)).await? {
        Event::Activity(Provider::Cache) => Ok(()),
        Event::Error { cause, .. } => Err(cause.into()),
        event => Err(format!("expected SQLite cache progress, got {event:?}").into()),
    }
}

async fn put(
    server: &mut Server<'_>,
    slot: PackedSlot,
    client: &mut TcpStream,
    payload: &[u8],
) -> TestResult<AbsoluteTime> {
    let expiration = AbsoluteTime::from_micros(server.anchor()?.now + 30_000_000);
    let mut bytes = vec![0; ipc::PUT_FIXED_LEN + payload.len()];
    ipc::Put {
        block_type: KIND,
        options: u32::from(RouteOptions::DEMULTIPLEX_EVERYWHERE.bits()),
        replication: 1,
        expiration,
        key: &KEY,
        payload,
    }
    .encode(&mut bytes)?;
    local_request(server, slot, client, &bytes).await?;
    cache_step(server).await?;
    cache_step(server).await?;
    Ok(expiration)
}

async fn get(
    server: &mut Server<'_>,
    slot: PackedSlot,
    client: &mut TcpStream,
    id: u8,
) -> TestResult {
    let request = local_results::get(&KEY, id, KIND)?;
    local_request(server, slot, client, &request).await?;
    cache_step(server).await
}

async fn stop(
    server: &mut Server<'_>,
    slot: PackedSlot,
    client: &mut TcpStream,
    id: u8,
) -> TestResult {
    let mut bytes = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop {
        key: &KEY,
        id: ipc::RequestId([id; 8]),
    }
    .encode(&mut bytes)?;
    local_request(server, slot, client, &bytes).await
}

async fn read_hit(
    server: &mut Server<'_>,
    slot: PackedSlot,
    client: &mut TcpStream,
    len: usize,
) -> TestResult<Vec<u8>> {
    cache_step(server).await?;
    if !server.local_output()? {
        return Err("the selected SQLite cache did not return a hit".into());
    }
    let mut wire = vec![0; ipc::RESULT_FIXED_LEN + len];
    drain_local(
        server.locals.get_mut(slot).ok_or(Fault::Stale)?,
        client,
        &mut wire,
    )
    .await?;
    Ok(wire)
}

fn assert_hit(reply: ipc::ResultMessage<'_>, id: u8, expiration: AbsoluteTime, payload: &[u8]) {
    assert_eq!(reply.key, &KEY);
    assert_eq!(reply.id, ipc::RequestId([id; 8]));
    assert_eq!(reply.expiration, expiration);
    assert_eq!(reply.payload, payload);
}

#[tokio::test]
async fn configured_sqlite_cache_survives_cancellation_and_is_empty_after_restart() -> TestResult {
    for in_memory in [b"YES".as_slice(), b"NO".as_slice()] {
        timeout(Duration::from_secs(8), async {
            let mut config = Configuration::default();
            config.set_value(b"dhtcache", b"DATABASE", Some(b"sqlite"))?;
            config.set_value(b"datacache-sqlite", b"IN_MEMORY", Some(in_memory))?;
            let settings = Settings::read(&config)?;
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;

            {
                let mut instances = Instances::default();
                let mut service = server(&mut instances, &settings)?;
                let (_, slot, mut client) = local_socket(&mut service, &listener).await?;
                let payload = b"before SQLite restart";
                let expiration = put(&mut service, slot, &mut client, payload).await?;

                get(&mut service, slot, &mut client, 1).await?;
                stop(&mut service, slot, &mut client, 1).await?;
                cache_step(&mut service).await?;
                assert!(
                    !service.local_output()?,
                    "a stopped GET must not send its hit"
                );

                get(&mut service, slot, &mut client, 2).await?;
                let wire = read_hit(&mut service, slot, &mut client, payload.len()).await?;
                assert_hit(ipc::ResultMessage::decode(&wire)?, 2, expiration, payload);
                assert_eq!(
                    service
                        .owner
                        .as_ref()
                        .ok_or(Fault::NotReady)?
                        .local_snapshot()
                        .cache_records,
                    0,
                    "a SQLite hit must not come from a heap mirror"
                );
                close_model(&mut service).await?;
                assert!(service.into_report().quiescent);
            }

            let mut instances = Instances::default();
            let mut service = server(&mut instances, &settings)?;
            let (_, slot, mut client) = local_socket(&mut service, &listener).await?;
            get(&mut service, slot, &mut client, 3).await?;
            cache_step(&mut service).await?;
            assert!(!service.local_output()?, "a restarted cache must be empty");
            stop(&mut service, slot, &mut client, 3).await?;
            // The restarted provider also exercises the split reply path.
            let payload = &[0x64; 4096];
            let expiration = put(&mut service, slot, &mut client, payload).await?;
            get(&mut service, slot, &mut client, 4).await?;
            let wire = read_hit(&mut service, slot, &mut client, payload.len()).await?;
            assert_hit(ipc::ResultMessage::decode(&wire)?, 4, expiration, payload);
            close_model(&mut service).await?;
            assert!(service.into_report().quiescent);
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await??;
    }
    Ok(())
}

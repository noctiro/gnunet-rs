use super::*;
use crate::startup::Settings;
use gnunet_block::{BlockType, plugins::Plugin};
use gnunet_config::Configuration;
use std::io;

#[tokio::test]
#[ignore = "requires GNUNET_TEST_POSTGRES_DSN for a disposable PostgreSQL database"]
async fn configured_cache_serves_live_ipc_after_a_cancelled_lookup() -> TestResult {
    let dsn = std::env::var("GNUNET_TEST_POSTGRES_DSN")
        .map_err(|_| io::Error::other("set GNUNET_TEST_POSTGRES_DSN to a disposable database"))?;
    let mut config = Configuration::default();
    config.set_value(b"dhtcache", b"DATABASE", Some(b"postgres"))?;
    config.set_value(b"datacache-postgres", b"CONFIG", Some(dsn.as_bytes()))?;
    let settings = Settings::read(&config)?;
    timeout(Duration::from_secs(15), async {
        let mut instances = Instances::default();
        let mut server = model_server_with_constructor(
            &mut instances,
            None,
            |_| {},
            |instances, ports, limits, blocks| {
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
        )?;
        server.blocks.plugins.push(Plugin::Test);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (_, slot, mut client) = local_socket(&mut server, &listener).await?;
        let key = [0x65; 64];
        let payload = b"temporary PostgreSQL cache";
        let expiry = server.anchor()?.now + 30_000_000;
        let kind = BlockType::TEST.0;
        let mut put = vec![0; ipc::PUT_FIXED_LEN + payload.len()];
        ipc::Put {
            block_type: kind,
            options: u32::from(RouteOptions::DEMULTIPLEX_EVERYWHERE.bits()),
            replication: 1,
            expiration: AbsoluteTime::from_micros(expiry),
            key: &key,
            payload,
        }
        .encode(&mut put)?;
        local_request(&mut server, slot, &mut client, &put).await?;
        local_request(
            &mut server,
            slot,
            &mut client,
            &local_results::get(&key, 1, kind)?,
        )
        .await?;
        let mut stop = [0; ipc::CONTROL_FIXED_LEN];
        ipc::Stop {
            key: &key,
            id: ipc::RequestId([1; 8]),
        }
        .encode(&mut stop)?;
        local_request(&mut server, slot, &mut client, &stop).await?;
        local_request(
            &mut server,
            slot,
            &mut client,
            &local_results::get(&key, 2, kind)?,
        )
        .await?;

        let mut wire = vec![0; ipc::RESULT_FIXED_LEN + payload.len()];
        let drive = async {
            while !matches!(
                server.drive(&[], None, &mut FixedEntropy, |_| {}).await?,
                Progress::Closed
            ) {}
            Ok::<_, Error>(())
        };
        tokio::select! {
            result = client.read_exact(&mut wire) => { result?; }
            closed = drive => {
                closed?;
                return Err(Fault::Closed.into());
            }
        }
        let reply = ipc::ResultMessage::decode(&wire)?;
        assert_eq!(reply.key, &key);
        assert_eq!(reply.id, ipc::RequestId([2; 8]));
        assert_eq!(reply.expiration, AbsoluteTime::from_micros(expiry));
        assert_eq!(reply.payload, payload);
        assert_eq!(
            server
                .owner
                .as_ref()
                .ok_or(Fault::NotReady)?
                .local_snapshot()
                .cache_records,
            0,
            "the result must not come from the heap backend"
        );
        close_model(&mut server).await
    })
    .await?
}

use crate::{
    GnNode,
    gns::{LocalOptions, LookupError, Parameters, RecordData, RecordFlags, RecordType},
};
use gnunet_config::Configuration;
use gnunet_crypto::gns::EdkeySecret;
use gnunet_gnscrypto::{Label, ZoneSecret};
use gnunet_namecache_client_host::{Client, EndpointSource, Instance, Limits, Outcome, Progress};
use gnunet_node_host::{CommunicatorSelection, Paths, ResolverInputs, Settings, Timing};
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use std::{
    error::Error,
    future::{Future, poll_fn},
    path::Path,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

const WAIT: Duration = Duration::from_secs(5);
const LABEL: &str = "sdk";
const ADDRESS: [u8; 4] = [192, 0, 2, 1];

#[test]
fn sdk_reads_a_signed_local_record_and_keeps_the_reply_after_join() -> Result<(), Box<dyn Error>> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let root = directory.path();
    let mut config = Configuration::default();
    config.set_value(b"nat", b"USE_STUN", Some(b"NO"))?;
    config.set_value(b"nat", b"ENABLE_UPNP", Some(b"NO"))?;
    config.set_number(b"nse", b"WORKBITS", 0)?;
    let node = GnNode::start(Settings {
        config,
        bootstrap_data_dir: None,
        paths: Paths {
            state: root.to_path_buf(),
            ipc: root.to_path_buf(),
        },
        communicators: CommunicatorSelection::outbound_tcp_only(),
        vpn: None,
        socket_policy: Default::default(),
        resolver: ResolverInputs::Datagram(Default::default()),
        nat_reversal: Default::default(),
        timing: Timing::start(WAIT, Duration::from_secs(1))?,
    })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let result = runtime.block_on(async {
        let deadline = Instant::now() + WAIT;
        while !node.is_ready() {
            let error = node.error();
            if !error.is_empty() {
                return Err(error.into());
            }
            if Instant::now() >= deadline {
                return Err("SDK GNS readiness deadline".into());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let zone = ZoneSecret::Edkey(EdkeySecret::from_seed([7; 32]));
        publish(root, &zone).await?;
        let query = Parameters::new(zone.public_key(), RecordType::A, LocalOptions::NO_DHT);
        let answer = node.lookup_gns(query, LABEL.as_bytes(), WAIT).await?;
        assert!(
            node.lookup_gns(query, b"absent", WAIT)
                .await?
                .records()
                .is_empty()
        );
        let mut pending = pin!(node.lookup_gns(query, LABEL.as_bytes(), WAIT));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            node.stop();
            Poll::Ready(())
        })
        .await;
        assert!(matches!(pending.await, Err(LookupError::NotReady)));
        assert!(matches!(
            node.lookup_gns(query, LABEL.as_bytes(), WAIT).await,
            Err(LookupError::NotReady)
        ));
        Ok::<_, Box<dyn Error>>(answer)
    });
    node.join();

    let reply = result?;
    let mut records = reply.records().iter();
    let record = records
        .next()
        .ok_or("SDK GNS reply omitted the signed record")??;
    assert_eq!(record.record_type, RecordType::A);
    assert_eq!(record.data, &ADDRESS);
    assert!(records.next().is_none());
    Ok(())
}

async fn publish(root: &Path, zone: &ZoneSecret) -> Result<(), Box<dyn Error>> {
    let clock = Arc::new(SystemClock);
    let now = clock.sample()?.now.as_micros();
    let record = RecordData {
        expiration_time: now + 60_000_000,
        record_type: RecordType::A,
        flags: RecordFlags::NONE,
        data: &ADDRESS,
    };
    let mut label_storage = [0; LABEL.len()];
    let label = Label::normalize(LABEL, &mut ['\0'; LABEL.len()], &mut label_storage)?;
    let mut plaintext = [0; 64];
    let size = gnunet_gnsrecord::serialize(&[record], &mut plaintext)?;
    let mut ciphertext = [0; 256];
    let block = zone.seal(
        label,
        record.expiration_time,
        &plaintext[..size],
        &mut ciphertext,
    )?;

    let instance = Instance::new();
    let source = EndpointSource::unix_with_clock(root.join("namecache"), clock);
    let mut client = Client::new(&instance, source, Limits::default())?;
    let operation = client.cache(block.as_bytes(), record.expiration_time)?;
    let deadline = Some(Instant::now() + WAIT);
    loop {
        match client.drive(deadline).await? {
            Progress::Completed(completion) => {
                assert_eq!(completion.operation, operation);
                assert!(matches!(
                    completion.outcome,
                    Outcome::Cache(gnunet_namecache_client_host::ipc::OK)
                ));
                return Ok(());
            }
            Progress::WaitDeadline | Progress::Closed => {
                return Err("NAMECACHE did not acknowledge the signed block".into());
            }
            Progress::Lost { cause, .. } => {
                return Err(format!("NAMECACHE connection lost: {cause:?}").into());
            }
            Progress::ConnectRetry { error, .. } => return Err(error.into()),
            Progress::Unavailable(error) => return Err(error.into()),
            _ => (),
        }
    }
}

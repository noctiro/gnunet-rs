use super::{Connection, Event, Service, SubscriberId, Subscribers, nse};
use gnunet_nse::{
    crypto::WorkBits,
    owner::{Config, Instance},
};
use gnunet_types::Error;
use std::{future::poll_fn, io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

type Failure = Box<dyn std::error::Error>;
type Owner<'a> = Service<'a, 0, 2>;

async fn attach(listen: &TcpListener, local: &mut Subscribers<'_>) -> Result<TcpStream, Failure> {
    let (client, server) = tokio::join!(TcpStream::connect(listen.local_addr()?), listen.accept());
    let (server, _) = server?;
    local.attach(Connection::from_tcp(server), nse::START_LEN)?;
    Ok(client?)
}

async fn step<'a>(local: &mut Subscribers<'a>, owner: &mut Owner<'a>) -> Result<Event, Failure> {
    Ok(timeout(
        Duration::from_secs(3),
        poll_fn(|cx| local.poll(cx, owner, false)),
    )
    .await??)
}

async fn start<'a>(
    client: &mut TcpStream,
    local: &mut Subscribers<'a>,
    owner: &mut Owner<'a>,
    now: u64,
) -> Result<SubscriberId<'a>, Failure> {
    let mut start = [0; nse::START_LEN];
    nse::encode_start(&mut start)?;
    client.write_all(&start).await?;
    for _ in 0..2 {
        if !matches!(step(local, owner).await?, Event::Activity) {
            return Err(io::Error::other("expected START read and dispatch").into());
        }
    }
    Ok(owner
        .admit_notification(now, |notification| {
            local.queue(notification)?;
            Ok(notification.subscriber())
        })?
        .ok_or(Error::NotReady)?)
}

async fn estimate<'a>(
    client: &mut TcpStream,
    local: &mut Subscribers<'a>,
    owner: &mut Owner<'a>,
) -> Result<nse::Estimate, Failure> {
    loop {
        match step(local, owner).await? {
            Event::Activity => {}
            Event::EstimateWritten => break,
            Event::Closed => {
                return Err(io::Error::other("expected original estimate write").into());
            }
        }
    }
    let mut bytes = [0; nse::ESTIMATE_LEN];
    timeout(Duration::from_secs(3), client.read_exact(&mut bytes)).await??;
    Ok(nse::Estimate::decode(&bytes)?)
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert original socket routing and retirement"
)]
async fn starts_can_arrive_out_of_admission_order_and_refresh_the_same_slot() -> Result<(), Failure>
{
    let mut instance = Instance::new();
    let mut owner = Owner::new(
        &mut instance,
        Config {
            work_bits: WorkBits::new(0)?,
            ..Config::default()
        },
    )?;
    let mut local = Subscribers::new(2)?;
    let listen = TcpListener::bind("127.0.0.1:0").await?;
    let mut first = attach(&listen, &mut local).await?;
    let mut second = attach(&listen, &mut local).await?;
    let started_second = start(&mut second, &mut local, &mut owner, 10).await?;
    assert_eq!(started_second.slot(), 1);
    assert_eq!(
        estimate(&mut second, &mut local, &mut owner)
            .await?
            .timestamp
            .as_micros(),
        10
    );
    let started_first = start(&mut first, &mut local, &mut owner, 20).await?;
    assert_eq!(started_first.slot(), 0);
    assert_eq!(
        estimate(&mut first, &mut local, &mut owner)
            .await?
            .timestamp
            .as_micros(),
        20
    );

    let refreshed = start(&mut second, &mut local, &mut owner, 30).await?;
    assert_eq!(refreshed, started_second);
    assert_eq!(
        estimate(&mut second, &mut local, &mut owner)
            .await?
            .timestamp
            .as_micros(),
        30
    );
    assert!(owner.next_notification(31)?.is_none());
    drop(second);
    assert!(matches!(step(&mut local, &mut owner).await?, Event::Closed));
    let mut replacement = attach(&listen, &mut local).await?;
    let successor = start(&mut replacement, &mut local, &mut owner, 40).await?;
    assert_eq!(successor.slot(), started_second.slot());
    assert_ne!(successor, started_second);
    assert_eq!(
        estimate(&mut replacement, &mut local, &mut owner)
            .await?
            .timestamp
            .as_micros(),
        40
    );
    Ok(())
}

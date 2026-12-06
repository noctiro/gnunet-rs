use super::{AddressCache, Limits};
use crate::{Failure, time::Clock};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_peerstore_client_host as ps;
use gnunet_transport::{
    Engine, Output, PeerId, Signer,
    p2p::{Challenge, Validation},
};
use gnunet_transport_ipc_host::Server;
use gnunet_types::{Entropy, Error};
use gnunet_wire::official::{MAX_MESSAGE_SIZE, peerstore};
use std::{
    future::{Future, poll_fn},
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

struct Key(EddsaPrivateKey);

struct Random;

impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0x71);
        Ok(())
    }
}

impl Signer for Key {
    fn identity(&self) -> PeerId {
        PeerId(*self.0.public_key().as_bytes())
    }

    fn sign_validation(&mut self, region: &[u8; 48]) -> Result<[u8; 64], Error> {
        Ok(*self.0.sign(35, region)?.as_bytes())
    }
}

fn frame(kind: u16, size: u16) -> Vec<u8> {
    let mut bytes = vec![0; usize::from(size)];
    bytes[..2].copy_from_slice(&size.to_be_bytes());
    bytes[2..4].copy_from_slice(&kind.to_be_bytes());
    bytes
}

fn authenticate(store: &mut AddressCache<'_>, seed: u8) -> Result<PeerId, Failure> {
    let mut local = Key(EddsaPrivateKey::from_seed([7; 32]));
    let mut remote = Key(EddsaPrivateKey::from_seed([seed; 32]));
    let peer = remote.identity();
    let now = store.clock.sample()?.now.as_micros();
    let mut random = Random;
    let mut engine = Engine::new(local.identity(), Default::default())?;
    let comm = engine.accept()?;
    let mut register = frame(1211, 16);
    register[4..8].copy_from_slice(&1u32.to_be_bytes());
    register[12..].copy_from_slice(b"tcp\0");
    engine.receive(&comm, &register, now, &mut local, &mut random)?;
    let mut queue = frame(1204, 74);
    queue[4..8].copy_from_slice(&1u32.to_be_bytes());
    queue[8..40].copy_from_slice(&peer.0);
    queue[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
    queue[48..56].copy_from_slice(&u64::MAX.to_be_bytes());
    queue[64..].copy_from_slice(b"tcp-local\0");
    engine.receive(&comm, &queue, now, &mut local, &mut random)?;
    let challenge = std::iter::from_fn(|| engine.output())
        .find_map(|out| match out {
            Output::Frame { bytes, .. } if bytes[2..4] == 1209u16.to_be_bytes() => {
                Some(Challenge::decode(&bytes[48..]))
            }
            _ => None,
        })
        .ok_or("no address-validation challenge")??;
    let validity = 60_000_000;
    let response = Validation {
        nonce: challenge.nonce,
        origin: challenge.origin,
        validity,
        signature: remote
            .sign_validation(&Validation::signed_region(&challenge.nonce, validity))?,
    }
    .encode();
    let mut incoming = frame(1202, u16::try_from(88 + response.len())?);
    incoming[16..24].copy_from_slice(&validity.to_be_bytes());
    incoming[24..56].copy_from_slice(&peer.0);
    incoming[88..].copy_from_slice(&response);
    engine.receive(&comm, &incoming, now, &mut local, &mut random)?;
    assert_eq!(engine.snapshot().connected, 1);
    let mut server = Server::new(engine, 1, 2 * MAX_MESSAGE_SIZE)?;
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    let Poll::Ready(result) = server.poll_identity_outputs(&mut context, store) else {
        return Err("cache admission blocked authenticated output".into());
    };
    result?;
    Ok(peer)
}

async fn during<T>(
    store: &mut AddressCache<'_>,
    work: impl Future<Output = Result<T, Failure>>,
) -> Result<T, Failure> {
    let mut work = std::pin::pin!(work);
    poll_fn(|cx| {
        if let Poll::Ready(result) = work.as_mut().poll(cx) {
            return Poll::Ready(result);
        }
        match store.poll(cx) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(())) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn read_store(socket: &mut UnixStream, peer: PeerId) -> Result<u32, Failure> {
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if len < header.len() {
        return Err("invalid PEERSTORE frame".into());
    }
    let mut bytes = vec![0; len];
    bytes[..header.len()].copy_from_slice(&header);
    socket.read_exact(&mut bytes[header.len()..]).await?;
    let peerstore::Request::Store(record) = peerstore::Request::decode(&bytes)? else {
        return Err("expected PEERSTORE STORE".into());
    };
    assert_eq!(record.record.peer, peer.0);
    assert_eq!(
        record.record.subsystem,
        Some(peerstore::TRANSPORT_URL_SUBSYSTEM)
    );
    assert_eq!(record.record.key, Some(peerstore::TRANSPORT_URL_KEY));
    assert_eq!(record.record.value, b"tcp-local\0");
    Ok(record.rid)
}

#[test]
fn refusal_and_lost_store_do_not_stop_the_address_cache() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let directory = gnunet_test_fixtures::private_directory()?;
            let path = directory.path().join("address-cache");
            let listener = UnixListener::bind(&path)?;
            let source = EndpointSource::unix(path);
            let time = Clock::new(source.clock())?;
            let mut instance = ps::Instance::new();
            let mut store = AddressCache::new(&mut instance, source, time, Limits::default())?;
            tokio::time::timeout(Duration::from_secs(3), async {
                let first = authenticate(&mut store, 9)?;
                let second = authenticate(&mut store, 11)?;
                let mut socket =
                    during(&mut store, async { Ok(listener.accept().await?.0) }).await?;
                let rid = during(&mut store, read_store(&mut socket, first)).await?;
                let mut result = [0; 12];
                peerstore::Response::StoreResult { rid, result: -1 }.encode(&mut result)?;
                socket.write_all(&result).await?;
                during(&mut store, read_store(&mut socket, second)).await?;
                assert_eq!(store.store_failures(), 1);
                drop(socket);
                let third = authenticate(&mut store, 13)?;
                let mut socket =
                    during(&mut store, async { Ok(listener.accept().await?.0) }).await?;
                // The new source sends the never-admitted hint, not the old STORE.
                during(&mut store, read_store(&mut socket, third)).await?;
                assert_eq!(store.dropped(), 1);
                assert_eq!(store.store_failures(), 2);
                assert!(store.reusable());
                Ok::<(), Failure>(())
            })
            .await??;
            Ok(())
        })
}

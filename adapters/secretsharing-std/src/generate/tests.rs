//! Singleton wire, identity and scheduling contracts.
use super::*;
use gnunet_wire::official::Frame;
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
fn check(value: bool) -> Result {
    if value {
        Ok(())
    } else {
        Err("generation source case failed".into())
    }
}
fn request(
    local: [u8; 32],
    peers: &[u8],
    threshold: u16,
    start: u64,
    deadline: u64,
) -> std::result::Result<Request, Error> {
    let raw = ipc::Request::Generate(ipc::Generate {
        session: &[7; 64],
        start,
        deadline,
        threshold,
        peers,
    });
    let mut bytes = Zeroizing::new(vec![0; raw.encoded_len()?]);
    raw.encode(bytes.as_mut())?;
    let ipc::Request::Generate(wire) = ipc::Request::decode(Frame::decode(&bytes)?)? else {
        return Err(Fault::Conflict.into());
    };
    Request::new(wire, Limits::default(), local)
}
#[test]
fn empty_or_exact_local_only() -> Result {
    let local = [9; 32];
    request(local, &[], 1, 10, 20)?;
    request(local, &local, 1, 10, 20)?;
    check(matches!(
        request(local, &[8; 32], 1, 10, 20),
        Err(Error::Protocol(Fault::Unsupported))
    ))
}
#[test]
fn unsupported_generation_never_becomes_an_owned_request() -> Result {
    check(matches!(
        request([9; 32], &[9; 32], 2, 10, 20),
        Err(Error::Protocol(Fault::Unsupported))
    ))?;
    let mut peers = [9; 64];
    peers[32..].fill(10);
    check(matches!(
        request([9; 32], &peers, 1, 10, 20),
        Err(Error::Protocol(Fault::Unsupported))
    ))
}
#[test]
fn invalid_generation_time_and_zero_threshold_are_refused() -> Result {
    check(request([9; 32], &[], 0, 10, 20).is_err())?;
    check(request([9; 32], &[], 1, 20, 20).is_err())?;
    check(request([9; 32], &[], 1, 21, 20).is_err())
}
#[test]
fn actual_secret_ready_shape_has_one_complete_row() -> Result {
    let group = math::Group::new()?;
    let peer = [9; 32];
    let limits = Limits::default();
    let math_limits = limits.decrypt.math;
    let mut job = LocalShareJob::new(&group, math_limits)?;
    for _ in 0..=1025 {
        if job.advance(&mut One, math_limits.units_per_turn)? == math::Progress::Ready {
            break;
        }
    }
    let material = job.take_result()?;
    let frame = encode_share(peer, &material, limits.index_order)?;
    check(frame.bytes().len() == RESPONSE_BYTES)?;
    let ipc::Response::SecretReady(share) = ipc::Response::decode(Frame::decode(frame.bytes())?)?
    else {
        return Err("wrong response kind".into());
    };
    check(share.threshold() == 1 && share.len() == 1 && share.my_peer() == 0)?;
    check(share.peer(0)? == Some(&peer))?;
    check(share.public_key()? == &group.generator().to_bytes())?;
    check(share.sigma(0)? == Some(&group.generator().to_bytes()))?;
    check(share.original_index(0, ipc::IndexOrder::native())? == Some(0))?;
    check(share.secret()? == material.secret().to_bytes().as_ref())
}

struct One;
impl math::Entropy for One {
    fn fill(&mut self, bytes: &mut [u8]) -> std::result::Result<(), Fault> {
        bytes.fill(0);
        *bytes.last_mut().ok_or(Fault::InvalidInput)? = 1;
        Ok(())
    }
}

struct Clock(std::sync::atomic::AtomicU64);
impl RuntimeClock for Clock {
    fn sample(&self) -> std::result::Result<gnunet_service_runtime::clock::ClockSample, Fault> {
        Ok(gnunet_service_runtime::clock::ClockSample {
            now: gnunet_types::AbsoluteTime::from_micros(
                self.0.load(std::sync::atomic::Ordering::Relaxed),
            ),
            revision: 0,
        })
    }
    fn subscribe(
        &self,
    ) -> std::result::Result<Box<dyn gnunet_service_runtime::clock::ClockSubscription>, Fault> {
        gnunet_service_runtime::clock::SystemClock.subscribe()
    }
}

#[test]
fn configured_identity_generates_without_ipc_and_waits_for_start() -> Result {
    use std::{sync::atomic::Ordering, task::Waker, time::Duration};
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _entered = runtime.enter();
    let key = Arc::new(gnunet_eddsa::EddsaPrivateKey::from_seed([7; 32]));
    let peer = *key.public_key().as_bytes();
    let clock = Arc::new(Clock(0.into()));
    let lifetime = Duration::from_secs(60);
    let bounds = Targets::new(clock.as_ref(), lifetime)?;
    let start = 10_000_000;
    let deadline = bounds.canonical;
    let limits = Limits::default();
    check(matches!(
        Singleton::new(
            clock.clone(),
            request(peer, &peer, 1, start, deadline)?,
            Limits {
                operation_bytes: Singleton::STORAGE_BYTES - 1,
                ..limits
            },
            bounds
        ),
        Err(Error::Protocol(Fault::Capacity))
    ))?;
    let mut owner = Singleton::new(
        clock.clone(),
        request(peer, &peer, 1, start, deadline)?,
        limits,
        bounds,
    )?;
    let mut cx = Context::from_waker(Waker::noop());
    let mut waiting = false;
    for _ in 0..=2048 {
        match owner.poll(&mut cx) {
            Poll::Ready(Ok(None)) => {}
            Poll::Pending => {
                waiting = true;
                break;
            }
            _ => return Err("generation terminated before the requested start".into()),
        }
    }
    check(waiting && owner.poll(&mut cx).is_pending())?;
    clock.0.store(start, Ordering::Relaxed);
    let Poll::Ready(Ok(Some(frame))) = owner.poll(&mut cx) else {
        return Err("prepared share was not released at the requested start".into());
    };
    let ipc::Response::SecretReady(share) = ipc::Response::decode(Frame::decode(frame.bytes())?)?
    else {
        return Err("expected SECRET_READY".into());
    };
    check(share.peer(0)? == Some(&peer) && share.threshold() == 1 && share.len() == 1)?;
    let report = owner.close();
    check(report.completed && report.identity == peer && report.entropy_error.is_none())
}

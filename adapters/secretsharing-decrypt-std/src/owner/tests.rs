use crate::{
    Bounds, Conclusion, ConsensusLimits, Decrypt, Error, Limits, Progress, Request, Sources,
};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_secretsharing as math;
use gnunet_service_runtime::clock::{
    AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock, SystemClock,
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{Frame, consensus as consensus_ipc, secretsharing as ipc};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::Instant;
use zeroize::Zeroizing;

#[cfg(unix)]
mod cooperative;

struct Clock(AtomicU64);

impl RuntimeClock for Clock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        SystemClock.subscribe()
    }
}

#[test]
fn singleton_waits_for_start_without_signing_or_sending_a_partial()
-> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let _entered = runtime.enter();
    let clock = Arc::new(Clock(1.into()));
    let start = 10_000_000;
    let deadline = 20_000_000;
    let bounds = Bounds::from_targets(
        AbsoluteTime::from_micros(deadline),
        Instant::now() + Duration::from_secs(20),
    )?;
    let identity = EddsaPrivateKey::from_seed([7; 32]).public_key();
    let local = *identity.as_bytes();
    let source = Sources::local(identity, clock.clone());
    let generator = math::Group::new()?.generator();
    let mut one = Zeroizing::new([0; ipc::FIELD_BYTES]);
    one[ipc::FIELD_BYTES - 1] = 1;
    let ciphertext = math::Ciphertext::new(generator, generator.element()).to_bytes();
    let order = ipc::IndexOrder::native();
    let fields = ipc::ShareFields {
        threshold: 1,
        my_peer: 0,
        public_key: &generator.to_bytes(),
        secret: &one,
        peers: &[local],
        sigmas: &[generator.to_bytes()],
        original_indices: &[5],
        order,
    };
    let mut share = Zeroizing::new(vec![0; fields.encoded_len()?]);
    fields.encode(share.as_mut())?;
    let wire = ipc::Request::Decrypt {
        start,
        deadline,
        ciphertext: &ciphertext,
        share: ipc::Share::decode(&share)?,
    };
    let mut bytes = Zeroizing::new(vec![0; wire.encoded_len()?]);
    wire.encode(bytes.as_mut())?;
    let limits = Limits::default();
    let prepared = source.bind(Request::from_frame(bytes, order, limits)?)?;
    drop(source);
    let mut owner = Decrypt::new(prepared, limits, bounds)?;
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..4096 {
        match owner.poll_progress(&mut cx) {
            Poll::Ready(Ok(Progress::Activity)) => continue,
            Poll::Pending => break,
            _ => return Err("singleton did not wait for its original start".into()),
        }
    }
    clock.0.store(start, Ordering::Relaxed);
    let Poll::Ready(Ok(Progress::Done(result))) = owner.poll_progress(&mut cx) else {
        return Err("singleton did not release the result after its original start".into());
    };
    let mut bytes = Zeroizing::new([0; ipc::DECRYPT_DONE_LEN]);
    let size = result.encode_response(bytes.as_mut())?;
    let report = owner
        .take_report()
        .ok_or("completed owner did not retire")?;
    if report.conclusion != Some(Conclusion::Decrypted)
        || report.signed
        || report.verified != 0
        || report.contribution.is_some()
        || !matches!(
            ipc::Response::decode(Frame::decode(&bytes[..size])?)?,
            ipc::Response::DecryptDone { success: 1, plaintext } if *plaintext == *one
        )
    {
        return Err("invalid singleton result or cooperative side effect".into());
    }
    Ok(())
}

struct UnavailableClock;

impl RuntimeClock for UnavailableClock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Err(Fault::NotReady)
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        Err(Fault::NotReady)
    }
}

#[test]
fn cooperative_decrypt_requires_consensus_before_clock_access()
-> Result<(), Box<dyn std::error::Error>> {
    let identity = EddsaPrivateKey::from_seed([1; 32]).public_key();
    let local = *identity.as_bytes();
    let sources = Sources::local(identity, Arc::new(UnavailableClock));
    for threshold in [1, 2] {
        if !matches!(
            sources.bind(request(&[local, [2; 32]], threshold)?),
            Err(Error::Protocol(Fault::Unsupported))
        ) {
            return Err("multi-peer decryption was admitted without CONSENSUS".into());
        }
    }
    if !matches!(
        sources.bind(request(&[[2; 32]], 1)?),
        Err(Error::Protocol(Fault::PermissionDenied))
    ) {
        return Err("a foreign local row was admitted".into());
    }
    let _local = sources.bind(request(&[local], 1)?)?;
    Ok(())
}

fn request(peers: &[[u8; 32]], threshold: u16) -> Result<Request, Box<dyn std::error::Error>> {
    let order = ipc::IndexOrder::native();
    let indices = (0..u16::try_from(peers.len())?).collect::<Vec<_>>();
    let sigmas = vec![[0; ipc::FIELD_BYTES]; peers.len()];
    let fields = ipc::ShareFields {
        threshold,
        my_peer: 0,
        public_key: &[0; ipc::FIELD_BYTES],
        secret: &[0; ipc::FIELD_BYTES],
        peers,
        sigmas: &sigmas,
        original_indices: &indices,
        order,
    };
    let mut share = Zeroizing::new(vec![0; fields.encoded_len()?]);
    fields.encode(&mut share)?;
    let wire = ipc::Request::Decrypt {
        start: 1,
        deadline: 2,
        ciphertext: &[0; ipc::CIPHERTEXT_BYTES],
        share: ipc::Share::decode(&share)?,
    };
    let mut frame = Zeroizing::new(vec![0; wire.encoded_len()?]);
    wire.encode(&mut frame)?;
    let request = Request::from_frame(frame, order, Limits::default())?;
    Ok(request)
}

#[test]
fn cooperative_request_must_fit_the_child_join_frame() -> Result<(), Box<dyn std::error::Error>> {
    let signer = EddsaPrivateKey::from_seed([1; 32]);
    let mut peers: [[u8; 32]; 25] =
        std::array::from_fn(|i| [u8::try_from(i).unwrap_or_default(); 32]);
    peers[0] = *signer.public_key().as_bytes();
    let sources = Sources::cooperative(
        signer,
        EndpointSource::unix_with_clock("unused".into(), Arc::new(UnavailableClock)),
        ConsensusLimits {
            frame_bytes: consensus_ipc::IPC_ELEMENT_PREFIX + ipc::DECRYPT_ELEMENT_BYTES,
            ..Default::default()
        },
    )?;
    sources.bind(request(&peers[..24], 2)?)?;
    match sources.bind(request(&peers, 2)?) {
        Err(Error::Protocol(Fault::Capacity)) => Ok(()),
        _ => Err("the first oversized CONSENSUS JOIN was not refused at request admission".into()),
    }
}

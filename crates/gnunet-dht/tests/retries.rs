//! Local GET scheduling across partial handoff, cancellation and retry refusal.
#![cfg(feature = "alloc")]
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check scheduling after each network owner transition"
)]

use gnunet_block::{
    bloom::NativeEndian,
    plugins::{Context, Work},
};
use gnunet_crypto::Entropy;
use gnunet_dht::{
    network::{self, JobKind, NetworkOwner, Policy},
    routing::Estimate,
    service::{BuiltinBlocks, Instance, Limits, LocalOwner, Outcome},
};
use gnunet_types::Error;
use gnunet_wire::official::dht::{GetMessage, ipc};

const KEY: [u8; 64] = [7; 64];
const ID: ipc::RequestId = ipc::RequestId([1; 8]);

struct FixedEntropy;

impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(0);
        Ok(())
    }
}

fn owner(instance: &mut Instance, frames: usize) -> Result<NetworkOwner<'_>, Error> {
    NetworkOwner::new(
        LocalOwner::new(instance, Limits::default())?,
        [1; 32],
        network::Limits {
            output_frames: frames,
            retry_micros: 10,
            operation_lifetime_micros: 100,
            ..network::Limits::default()
        },
        Policy {
            estimate: Estimate::new(1.0)?,
        },
    )
}

fn blocks() -> BuiltinBlocks<'static, 'static> {
    BuiltinBlocks {
        context: Context::new(&[], NativeEndian::native()),
        work: Work {
            hello: gnunet_hello::Scratch::Fixed(&mut []),
            hello_limits: gnunet_hello::Limits {
                maximum_input_bytes: 0,
                maximum_address_bytes: 0,
                maximum_addresses: 0,
            },
            hello_profile: gnunet_hello::SignatureProfile::Gnunet029,
            pow: gnunet_block::revocation::Scratch::Fixed(&mut []),
        },
    }
}

fn get(tag: u8, replication: u32) -> Result<[u8; ipc::GET_FIXED_LEN + 1], Error> {
    let mut wire = [0; ipc::GET_FIXED_LEN + 1];
    ipc::Get {
        options: 0,
        replication,
        block_type: 65_000,
        key: &KEY,
        id: ID,
        extended_query: &[tag],
    }
    .encode(&mut wire)?;
    Ok(wire)
}

fn send_matches(work: network::Work<'_, '_>, tag: u8, deadline: u64) -> Result<(), Error> {
    let network::Work::Send {
        kind: JobKind::Get,
        frame,
        until,
        ..
    } = work
    else {
        return Err(Error::Conflict);
    };
    let get = GetMessage::decode(frame.slices()[0])?;
    assert_eq!(get.key, &KEY);
    assert_eq!(get.extended_query, &[tag]);
    assert_eq!(until, deadline);
    Ok(())
}

#[test]
fn a_partial_fanout_holds_only_its_own_query() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance, 6)?;
    let mut blocks = blocks();
    let mut entropy = FixedEntropy;
    owner.connect_peer([2; 32])?;
    owner.connect_peer([3; 32])?;
    let first = owner.connect_client()?;
    let second = owner.connect_client()?;
    let third = owner.connect_client()?;

    // All three use the same wire key and ID on different original clients.
    // The third has an earlier retry time than the second after clock rollback.
    for (client, tag, now) in [(first, 1, 15), (second, 2, 30), (third, 3, 10)] {
        owner.ingest_client(client, &get(tag, 2)?, now, &mut blocks, &mut entropy)?;
    }
    assert_eq!(owner.next_wakeup(), Some(110));
    let original = owner.jobs().collect::<Vec<_>>();
    let [removed, retained, rest @ ..] = original.as_slice() else {
        return Err(Error::NotReady);
    };
    assert_eq!(rest.len(), 4);
    owner.cancel_job(removed.job)?;
    for job in rest {
        owner.admitted(job.job, job.peer)?;
    }
    assert_eq!(owner.next_wakeup(), Some(20));

    owner.tick(40, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().jobs, 3);
    assert_eq!(owner.job_info(retained.job).ok_or(Error::Stale)?.until, 115);
    for work in owner.work().skip(1) {
        send_matches(work, 2, 140)?;
    }
    assert_eq!(owner.next_wakeup(), Some(20));

    let mut stop = [0; ipc::CONTROL_FIXED_LEN];
    ipc::Stop { key: &KEY, id: ID }.encode(&mut stop)?;
    assert_eq!(
        owner.ingest_client(first, &stop, 41, &mut blocks, &mut entropy)?,
        Outcome::Stopped(1)
    );
    assert!(!owner.owns_job(retained.job));
    assert_eq!(owner.snapshot().jobs, 2);
    owner.tick(41, &mut blocks, &mut entropy)?;
    assert_eq!(owner.snapshot().jobs, 4);

    owner.disconnect_client(second)?;
    assert_eq!(owner.snapshot().jobs, 2);
    for work in owner.work() {
        send_matches(work, 3, 141)?;
    }
    assert_eq!(owner.next_wakeup(), Some(141));
    let expired = owner.jobs().next().ok_or(Error::NotReady)?.job;
    owner.tick(141, &mut blocks, &mut entropy)?;
    assert!(!owner.owns_job(expired));
    assert_eq!(owner.snapshot().jobs, 2);
    for work in owner.work() {
        send_matches(work, 3, 241)?;
    }
    Ok(())
}

#[test]
fn capacity_refusal_keeps_the_due_query_and_the_other_jobs_deadline() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut owner = owner(&mut instance, 1)?;
    let mut blocks = blocks();
    let mut entropy = FixedEntropy;
    owner.connect_peer([2; 32])?;
    let first = owner.connect_client()?;
    let second = owner.connect_client()?;
    owner.ingest_client(first, &get(1, 1)?, 17, &mut blocks, &mut entropy)?;
    owner.tick(25, &mut blocks, &mut entropy)?;
    assert_eq!(owner.next_wakeup(), Some(117));
    let previous = owner.jobs().next().ok_or(Error::NotReady)?;
    owner.admitted(previous.job, previous.peer)?;
    owner.ingest_client(second, &get(2, 1)?, 19, &mut blocks, &mut entropy)?;
    let other = owner.jobs().next().ok_or(Error::NotReady)?;
    assert_eq!(owner.next_wakeup(), Some(27));
    assert_eq!(
        owner.tick(27, &mut blocks, &mut entropy),
        Err(Error::Capacity)
    );
    assert_eq!(owner.next_wakeup(), Some(27));
    assert_eq!(owner.job_info(other.job).ok_or(Error::Stale)?.until, 119);
    owner.admitted(other.job, other.peer)?;

    owner.tick(28, &mut blocks, &mut entropy)?;
    send_matches(owner.next_work().ok_or(Error::NotReady)?, 1, 128)?;
    assert_eq!(owner.next_wakeup(), Some(29));
    Ok(())
}

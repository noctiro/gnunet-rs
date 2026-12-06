use super::*;

struct FixedEntropy(u8);
impl Entropy for FixedEntropy {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(self.0);
        Ok(())
    }
}
struct NoSigning;
impl Signer for NoSigning {
    fn identity(&self) -> PeerId {
        PeerId([1; 32])
    }
    fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
        Err(Error::Unsupported)
    }
}
fn check(condition: bool) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}
const ADDRESS: &[u8] = b"tcp-127.0.0.1:1";
const PEER: [u8; 32] = [2; 32];

fn queue_request(kind: u16, credit: u64) -> Result<Vec<u8>, Error> {
    let address = ADDRESS;
    let mut frame = message(kind, if kind == 1204 { 65 + address.len() } else { 64 })?;
    frame[4..8].copy_from_slice(&1u32.to_be_bytes());
    frame[8..40].copy_from_slice(&PEER);
    frame[44..48].copy_from_slice(&1024u32.to_be_bytes());
    frame[48..56].copy_from_slice(&credit.to_be_bytes());
    if kind == 1204 {
        frame[64..64 + address.len()].copy_from_slice(address);
    }
    Ok(frame)
}
fn setup(credit: u64) -> Result<(Engine, ClientId), Error> {
    let mut engine = Engine::new(PeerId([1; 32]), Limits::default())?;
    let owner = engine.accept()?;
    let mut registration = message(1211, 16)?;
    registration[4..8].copy_from_slice(&1u32.to_be_bytes());
    registration[12..16].copy_from_slice(b"tcp\0");
    let _registration = engine.receive(
        &owner,
        &registration,
        0,
        &mut NoSigning,
        &mut FixedEntropy(17),
    )?;
    let _setup = engine.receive(
        &owner,
        &queue_request(1204, credit)?,
        0,
        &mut NoSigning,
        &mut FixedEntropy(17),
    )?;
    Ok((engine, owner))
}
fn take_challenges(engine: &mut Engine) -> Result<Vec<Challenge>, Error> {
    let mut challenges = Vec::new();
    while let Some(output) = engine.output() {
        if let Output::Frame { bytes, .. } = output
            && Frame::decode(&bytes)?.header().message_type().value() == 1209
        {
            let payload = bytes.get(48..).ok_or(Error::Truncated)?;
            if Frame::decode(payload)?.header().message_type().value() == 1303 {
                challenges.push(Challenge::decode(payload)?);
            }
        }
    }
    Ok(challenges)
}

#[test]
fn local_challenge_deduplication_survives_dispatch_deferral() -> Result<(), Error> {
    let (mut engine, owner) = setup(0)?;
    let times = Times::shared_coordinate(0);
    let key = PendingControl::Challenge(engine.routes[0].serial);

    engine.enqueue_challenge(0, times)?;
    let mut attempt = engine.jobs.checkout(0, false).ok_or(Error::NotFound)?;
    check(engine.enqueue_challenge(0, times) == Err(Error::Conflict))?;
    attempt.job.deferred = Some(Error::Capacity);
    engine.jobs.requeue(attempt);
    check(engine.jobs.checkout(0, false).is_none())?;
    check(engine.enqueue_challenge(0, times) == Err(Error::Conflict))?;

    let retry = engine.jobs.checkout(0, true).ok_or(Error::NotFound)?;
    let original = engine.jobs.finish(retry);
    engine.buffered_other -= original.charge();
    engine.enqueue_challenge(0, times)?;
    engine.close(&owner)?;
    check(!engine.jobs.has_control(key))
}

#[test]
fn ordinary_credit_replenishment_cannot_restart_challenge_each_turn() -> Result<(), Error> {
    let (mut engine, owner) = setup(1)?;
    check(take_challenges(&mut engine)?.len() == 1)?;
    let nonce = engine.routes[0].nonce;
    for now in 1..=4 {
        let _credit = engine.receive(
            &owner,
            &queue_request(1222, 1)?,
            now,
            &mut NoSigning,
            &mut FixedEntropy(17),
        )?;
        let _tick = engine.tick(now, &mut FixedEntropy(17))?;
        check(take_challenges(&mut engine)?.is_empty())?;
        check(engine.routes[0].challenge_next == RETRY)?;
        check(engine.routes[0].challenge_last == 0)?;
    }
    let _tick = engine.tick(RETRY, &mut FixedEntropy(17))?;
    check(take_challenges(&mut engine)?.len() == 1)?;
    check(engine.routes[0].nonce == nonce)?;
    check(engine.routes[0].challenge_first == 0)?;
    check(engine.routes[0].challenge_last == RETRY)
}

#[test]
fn first_usable_credit_is_immediate_but_short_requested_retry_keeps_floor() -> Result<(), Error> {
    let (mut engine, owner) = setup(0)?;
    check(take_challenges(&mut engine)?.is_empty())?;
    let first = 10;
    let _credit = engine.receive(
        &owner,
        &queue_request(1222, 1)?,
        first,
        &mut NoSigning,
        &mut FixedEntropy(17),
    )?;
    let _tick = engine.tick(first, &mut FixedEntropy(17))?;
    check(take_challenges(&mut engine)?.len() == 1)?;
    let floor = first + RETRY;
    check(engine.routes[0].challenge_not_before == floor)?;
    // The same production scheduler is used after a verified short-TTL
    // response and liveness/credit recovery. These inputs are clock values,
    // not a fabricated signature or validation/physical-write receipt.
    let time = Times::new(MonoInstant(first + 1), AbsoluteTime::from_micros(800_000));
    engine.routes[0].schedule_challenge(time, first + 2);
    check(engine.routes[0].challenge_next == floor)?;
    check(engine.routes[0].monitor_next_validation == 800_000 + RETRY - 1)?;
    engine.close(&owner)?;
    check(engine.routes.is_empty())
}

#[test]
fn fresh_address_hint_recovers_an_expired_challenge_on_the_existing_queue() -> Result<(), Error> {
    let (mut engine, _owner) = setup(8)?;
    let challenges = take_challenges(&mut engine)?;
    let [original] = challenges.as_slice() else {
        return Err(Error::Conflict);
    };
    let now = UNCONFIRMED + 1;
    let mut entropy = FixedEntropy(29);
    let _tick = engine.tick(now, &mut entropy)?;
    check(take_challenges(&mut engine)?.is_empty())?;

    let app = engine.accept()?;
    let mut hint = [0; 64];
    let len = ValidateAddress::encode_parts(1, PEER, &[ADDRESS], &mut hint)?;
    let _hint = engine.receive(&app, &hint[..len], now, &mut NoSigning, &mut entropy)?;
    check(engine.output().is_none())?;
    let _tick = engine.tick(now, &mut entropy)?;
    let challenges = take_challenges(&mut engine)?;
    let [fresh] = challenges.as_slice() else {
        return Err(Error::Conflict);
    };
    check(fresh.nonce != original.nonce && fresh.origin == now)?;
    let snapshot = engine.snapshot();
    check(snapshot.queues == 1 && snapshot.address_creates_issued == 0 && snapshot.connected == 0)
}

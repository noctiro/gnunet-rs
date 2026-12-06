use super::*;
use crate::peer::Carrier;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_session_crypto::exchange::EcdheSecret;
use gnunet_tcp_communicator_core::{
    session::{
        Buffers, CIPHERTEXT_CAPACITY, CompletionSlot, Effect, Identity, Policy, REPLAY_CAPACITY,
        ReplaySlot, ResultKind, Scope, Session, Time,
    },
    wire,
};
use gnunet_types::Entropy;
use std::{num::NonZeroUsize, time::Duration};

struct Backing {
    scope: Scope,
    rx: Vec<u8>,
    tx: Vec<u8>,
    callbacks: [CompletionSlot; 1],
    replay: [ReplaySlot; REPLAY_CAPACITY],
}

impl Default for Backing {
    fn default() -> Self {
        Self {
            scope: Scope::new(),
            rx: vec![0; wire::MAX_RECORD],
            tx: vec![0; CIPHERTEXT_CAPACITY],
            callbacks: [CompletionSlot::default()],
            replay: [const { ReplaySlot::new() }; REPLAY_CAPACITY],
        }
    }
}

struct TestEntropy;

impl Entropy for TestEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        bytes.fill(0x93);
        Ok(())
    }
}

fn admit<'a>(
    sessions: &mut Sessions<'a>,
    core: Box<Session<'a>>,
    qid: u32,
    bounds: HandshakeBounds,
) -> Result<(), Error> {
    sessions
        .insert(Key(u64::from(qid)), core, |core| Peer {
            core,
            carrier: Carrier::Closed,
            address: Vec::new(),
            network: 0,
            qid,
            queue: false,
            reannounce: false,
            input: None,
            initial: Some(bounds),
            pending_send: None,
            sends: VecDeque::new(),
        })
        .map_err(|rejected| rejected.reason)
}

#[test]
fn sparse_retirement_reclaims_rows_and_preserves_the_original_deadline_and_wake()
-> Result<(), Error> {
    const BURST: u32 = 24;
    let signing = EddsaPrivateKey::from_seed([2; 32]);
    let exchange = EcdheSecret::from_eddsa_seed([2; 32]);
    let identity = Identity::new(&signing, &exchange)?;
    let time = Time { now: 1, signed: 1 };
    let policy = Policy {
        max_backpressure: 1,
        ..Policy::reference(NonZeroUsize::MIN)
    };
    let hard = Instant::now() + Duration::from_secs(60);
    let mut backing: Vec<_> = (0..=BURST).map(|_| Backing::default()).collect();
    let mut sessions = Sessions::new(BURST as usize)?;
    let mut cores = backing.iter_mut().map(|backing| {
        Session::new(
            &mut backing.scope,
            identity,
            None,
            Buffers::borrowed(
                &mut backing.rx,
                &mut backing.tx,
                &mut backing.callbacks,
                &mut backing.replay,
            ),
            policy,
            time,
            &mut TestEntropy,
        )
        .map(Box::new)
    });
    for qid in 1..=BURST {
        let core = cores.next().ok_or(Error::Conflict)??;
        admit(&mut sessions, core, qid, HandshakeBounds::new(80, hard)?)?;
    }
    let survivor = Key(u64::from(BURST));
    let original_core = std::ptr::from_ref(sessions.get(survivor)?.core.as_ref());
    let original_capacity = sessions.rows.row_capacity();
    sessions.begin_turn(time.now, Waker::noop());
    let stale = sessions.pop_ready().ok_or(Error::NotReady)?;
    let mut live = None;
    while let Some(peer) = sessions.pop_ready() {
        live = Some(peer);
    }
    let live = live.ok_or(Error::NotReady)?;
    for id in 1..u64::from(BURST) {
        let key = Key(id);
        {
            let mut session = sessions.get_mut(key)?;
            session.core.native_lost();
            let close = session.core.next_effect()?.ok_or(Error::NotReady)?;
            assert!(matches!(session.core.effect(close)?, Effect::Close));
            session
                .core
                .acknowledge(close, ResultKind::Success, time, &mut TestEntropy)?;
        }
        assert_eq!(sessions.next_retirement(), Some(key));
        drop(sessions.retire(sessions.position(key)?)?);
    }
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions.rows.extent(), BURST as usize);
    assert!(sessions.rows.row_capacity() <= original_capacity / 4);
    assert_eq!(sessions.ready_row(live.slot).key, survivor);
    assert!(std::ptr::eq(
        sessions.get(survivor)?.core.as_ref(),
        original_core
    ));

    let replacement = BURST + 1;
    let core = cores.next().ok_or(Error::Conflict)??;
    admit(
        &mut sessions,
        core,
        replacement,
        HandshakeBounds::new(20, hard)?,
    )?;
    sessions.begin_turn(time.now, Waker::noop());
    let ready = sessions.pop_ready().ok_or(Error::NotReady)?;
    assert_eq!(ready.slot, stale.slot);
    assert_eq!(
        sessions.ready_row(ready.slot).key,
        Key(u64::from(replacement))
    );
    assert!(sessions.pop_ready().is_none());
    stale.wake.wake();
    assert!(!sessions.ready_again());
    live.wake.wake();
    sessions.begin_turn(time.now, Waker::noop());
    assert_eq!(sessions.pop_ready().ok_or(Error::NotReady)?.slot, live.slot);
    assert!(sessions.pop_ready().is_none());

    assert!(
        matches!(sessions.expire_before_io(20), Some((key, HostError::Core(Error::Deadline))) if key == Key(u64::from(replacement)))
    );
    assert!(sessions.expire_before_io(79).is_none());
    assert!(
        matches!(sessions.expire_before_io(80), Some((key, HostError::Core(Error::Deadline))) if key == survivor)
    );
    Ok(())
}

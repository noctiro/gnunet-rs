//! Engine-issued queue fixtures without native sockets or Actor IO.
use gnunet_crypto::{EddsaPrivateKey, Entropy};
use gnunet_transport::{
    ClientId, Engine, Output, PeerId, Signer, Times,
    communicator::SEND_PREFIX_LEN,
    dv_bridge::DirectQueue,
    p2p::{Challenge, Validation},
};
use gnunet_types::Error;
use gnunet_wire::official::communicator::{Characteristics, Queue, Request};

pub(super) const LOCAL: PeerId = PeerId([1; 32]);
const TIME: Times = Times::shared_coordinate(10);

struct Local;
impl Signer for Local {
    fn identity(&self) -> PeerId {
        LOCAL
    }

    fn sign_validation(&mut self, _: &[u8; 48]) -> Result<[u8; 64], Error> {
        Err(Error::Unsupported)
    }
}

struct Random;
impl Entropy for Random {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), Error> {
        output.fill(9);
        Ok(())
    }
}

pub(super) fn peer(seed: u8) -> PeerId {
    PeerId(
        *EddsaPrivateKey::from_seed([seed; 32])
            .public_key()
            .as_bytes(),
    )
}

pub(super) struct TestQueues {
    engine: Engine,
    owner: ClientId,
}

impl TestQueues {
    pub(super) fn new() -> Result<Self, Error> {
        let mut engine = Engine::new(LOCAL, Default::default())?;
        let owner = engine.accept()?;
        let mut queues = Self { engine, owner };
        queues.submit(Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"tcp",
        })?;
        Ok(queues)
    }

    fn submit(&mut self, request: Request<'_>) -> Result<(), Error> {
        let mut bytes = vec![0; request.encoded_len()?];
        request.encode(&mut bytes)?;
        self.engine
            .receive_at(&self.owner, &bytes, TIME, &mut Local, &mut Random)
            .map(|_| ())
    }

    pub(super) fn add(&mut self, seed: u8, id: u32) -> Result<DirectQueue, Error> {
        let remote = EddsaPrivateKey::from_seed([seed; 32]);
        let peer = *remote.public_key().as_bytes();
        let validate = !self
            .engine
            .dv_direct_queues(TIME)
            .any(|q| q.peer().0 == peer);
        self.submit(Request::QueueSetup(
            Queue {
                id,
                peer,
                network: 1,
                mtu: 1024,
                length: if validate { u64::MAX } else { 0 },
                priority: 0,
                status: 0,
            },
            b"tcp-test-queue",
        ))?;
        if validate {
            let Output::Frame { bytes, .. } = self.engine.output().ok_or(Error::NotReady)? else {
                return Err(Error::Malformed);
            };
            let challenge =
                Challenge::decode(bytes.get(SEND_PREFIX_LEN..).ok_or(Error::Truncated)?)?;
            let message_id = bytes[8..16].try_into().map_err(|_| Error::Truncated)?;
            let validity = 900_000;
            let validation = Validation {
                nonce: challenge.nonce,
                origin: challenge.origin,
                validity,
                signature: *remote
                    .sign(35, &Validation::signed_region(&challenge.nonce, validity))?
                    .as_bytes(),
            }
            .encode();
            self.submit(Request::Incoming {
                flow_control: false,
                flow_id: [0; 8],
                validity,
                peer,
                neighbour: [0; 32],
                message: &validation,
            })?;
            self.submit(Request::Sent {
                queue: id,
                peer,
                message_id,
                status: 1,
            })?;
            // Other unit tests only need the minted queue, not STORE effects.
            while self.engine.output().is_some() {}
        }
        self.engine
            .dv_direct_queue(&self.owner, PeerId(peer), id, TIME)
    }

    pub(super) fn remove(&mut self, queue: &DirectQueue) -> Result<(), Error> {
        self.submit(Request::QueueDown(queue.queue(), queue.peer().0))
    }
}

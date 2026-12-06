use crate::{Bounds, Conclusion, Decrypt, Error, Limits, Progress, Request, Sources};
use gnunet_client_host::EndpointSource;
use gnunet_consensus_client_host as consensus;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_secretsharing as math;
use gnunet_service_runtime::clock::{AbsoluteTime, RuntimeClock, SystemClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{Frame, consensus::ClientRequest, secretsharing as ipc};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    time::Instant,
};
use zeroize::Zeroizing;

type TestError = Box<dyn std::error::Error + Send + Sync>;

struct TestEntropy(u8);

impl math::Entropy for TestEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Fault> {
        bytes.fill(0);
        *bytes.last_mut().ok_or(Fault::InvalidInput)? = self.0;
        Ok(())
    }
}

fn field(value: u8) -> [u8; ipc::FIELD_BYTES] {
    let mut bytes = [0; ipc::FIELD_BYTES];
    bytes[ipc::FIELD_BYTES - 1] = value;
    bytes
}

fn finish_math(
    mut advance: impl FnMut() -> Result<math::Progress, math::Error>,
) -> Result<(), TestError> {
    for _ in 0..128 {
        if advance()? == math::Progress::Ready {
            return Ok(());
        }
    }
    Err("fixture arithmetic did not finish".into())
}

async fn frame(stream: &mut UnixStream) -> Result<Vec<u8>, TestError> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let size = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if size < header.len() {
        return Err("short native frame".into());
    }
    let mut bytes = vec![0; size];
    bytes[..4].copy_from_slice(&header);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}

async fn expect_eof(mut stream: UnixStream) -> Result<(), TestError> {
    if stream.read(&mut [0]).await? == 0 {
        Ok(())
    } else {
        Err("an unexpected frame followed original decryption".into())
    }
}

#[test]
fn rejected_early_proof_does_not_reserve_its_roster_position() -> Result<(), TestError> {
    run(Case::TwoOfTwo)
}

#[test]
fn concluded_round_without_a_quorum_returns_a_negative_response() -> Result<(), TestError> {
    run(Case::Insufficient)
}

#[test]
fn one_of_two_still_publishes_its_partial_before_decrypting() -> Result<(), TestError> {
    run(Case::OneOfTwo)
}

#[test]
fn mismatched_local_share_does_not_connect_to_consensus() -> Result<(), TestError> {
    run(Case::InvalidShare)
}

#[test]
fn roster_index_and_interpolation_space_are_required_before_connecting() -> Result<(), TestError> {
    run(Case::InsufficientStorage)
}

#[derive(Clone, Copy)]
enum Case {
    TwoOfTwo,
    Insufficient,
    OneOfTwo,
    InvalidShare,
    InsufficientStorage,
}

fn run(case: Case) -> Result<(), TestError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), exercise(case)).await })?
}

async fn exercise(case: Case) -> Result<(), TestError> {
    let directory = gnunet_test_fixtures::private_directory()?;
    let consensus_path = directory.path().join("consensus");
    let consensus_listener = UnixListener::bind(&consensus_path)?;
    let clock = Arc::new(SystemClock);
    let now = clock.sample()?.now;
    let expires = AbsoluteTime::from_micros(now.as_micros() + 15_000_000);
    let bounds = Bounds::from_targets(expires, Instant::now() + Duration::from_secs(15))?;
    let proof = ClientRequest::Insert {
        element_type: 0,
        data: &[0; ipc::DECRYPT_ELEMENT_BYTES],
    }
    .encoded_len()?;
    let mut limits = Limits {
        math: math::Limits {
            units_per_turn: 64,
            ..Default::default()
        },
        ..Default::default()
    };
    if matches!(case, Case::InsufficientStorage) {
        // Room for the rows, proofs and interpolation, but not the peer index.
        limits.math.retained_bytes = 2
            * (size_of::<math::Participant>() + size_of::<math::VerifiedPartial>())
            + math::CombineJob::workspace_bytes(2)?;
    }
    let signer = EddsaPrivateKey::from_seed([17; 32]);
    let local = *signer.public_key().as_bytes();
    let remote_key = EddsaPrivateKey::from_seed([19; 32]);
    let remote = *remote_key.public_key().as_bytes();
    let group = math::Group::new()?;
    let generator = group.generator();
    let power = |exponent| {
        (0..exponent).fold(math::Subgroup::identity(), |acc, _| {
            acc.multiply(generator, &group)
        })
    };
    // Evaluate at original indices 4 and 8 (points 5 and 9).
    let (threshold, scalars) = match case {
        Case::TwoOfTwo | Case::Insufficient | Case::InvalidShare | Case::InsufficientStorage => {
            (2, [17, 29])
        }
        Case::OneOfTwo => (1, [2, 2]),
    };
    let public = power(2);
    let sigma = scalars.map(power);
    let expected = field(42);
    let units = limits.math.units_per_turn;
    let mut encrypt = math::EncryptJob::new(
        public,
        math::Plaintext::from_bytes(&expected),
        &group,
        limits.math,
    )?;
    let mut random = TestEntropy(7);
    finish_math(|| encrypt.advance(&mut random, units))?;
    let ciphertext = encrypt.take_result()?;
    let cipher = ciphertext.to_bytes();
    let remote_proof = |scalar: u8| -> Result<[u8; ipc::DECRYPT_ELEMENT_BYTES], TestError> {
        let mut prover = math::PartialProver::new(
            &group,
            ciphertext,
            math::Participant {
                peer: remote,
                original_index: 8,
                sigma: power(scalar),
            },
            math::Scalar::from_bytes(&Zeroizing::new(field(scalar)))?,
            limits.math,
        )?;
        let mut random = TestEntropy(11);
        finish_math(|| prover.advance(&mut random, units))?;
        Ok(prover.take_signed(&remote_key)?.into_parts().0)
    };
    let remote_proofs = if matches!(case, Case::TwoOfTwo) {
        // Both are signed by the actual peer. The first has a different share
        // and must fail the staged proof check, leaving room for its retry.
        Some([remote_proof(scalars[1] + 1)?, remote_proof(scalars[1])?])
    } else {
        None
    };
    let scalar = Zeroizing::new(field(
        scalars[0] + u8::from(matches!(case, Case::InvalidShare)),
    ));
    let order = ipc::IndexOrder::native();
    let fields = ipc::ShareFields {
        threshold,
        my_peer: 0,
        public_key: &public.to_bytes(),
        secret: &scalar,
        peers: &[local, remote],
        sigmas: &sigma.map(math::Subgroup::to_bytes),
        original_indices: &[4, 8],
        order,
    };
    let mut share = Zeroizing::new(vec![0; fields.encoded_len()?]);
    fields.encode(&mut share)?;
    let wire = ipc::Request::Decrypt {
        start: now.as_micros(),
        deadline: expires.as_micros(),
        ciphertext: &cipher,
        share: ipc::Share::decode(&share)?,
    };
    let mut request = Zeroizing::new(vec![0; wire.encoded_len()?]);
    wire.encode(&mut request)?;
    let request = Request::from_frame(request, order, limits)?;
    let sources = Sources::cooperative(
        signer,
        EndpointSource::unix_with_clock(consensus_path, clock),
        consensus::Limits {
            frame_bytes: proof,
            queued_bytes: proof,
            ..Default::default()
        },
    )?;
    let decrypt = Decrypt::new(sources.bind(request)?, limits, bounds);
    if matches!(case, Case::InsufficientStorage) {
        if !matches!(decrypt, Err(Error::Protocol(gnunet_types::Error::Capacity))) {
            return Err("roster index budget was not enforced at admission".into());
        }
        return no_connection(consensus_listener);
    }
    let mut decrypt = decrypt?;
    if matches!(case, Case::InvalidShare) {
        loop {
            match decrypt.progress().await {
                Err(Error::Math(math::Error::InvalidProof)) => break,
                Ok(Progress::Activity) => {}
                _ => return Err("invalid share did not fail at commitment verification".into()),
            }
        }
        let report = decrypt.take_report().ok_or("failed owner did not retire")?;
        if report.signed || report.conclusion.is_some() || report.consensus_loss.is_some() {
            return Err("invalid local share reached the cooperative source".into());
        }
        return no_connection(consensus_listener);
    }
    let session = decrypt.session_id();
    let peer = tokio::spawn(async move {
        let (mut connection, _) = consensus_listener.accept().await?;
        let join_frame = frame(&mut connection).await?;
        let ClientRequest::Join(join) = ClientRequest::decode(&join_frame)? else {
            return Err::<_, TestError>("expected the original JOIN".into());
        };
        if join.peers != [local, remote]
            || join.session != session
            || join.start != now.as_micros()
            || join.deadline != expires.as_micros()
        {
            return Err("unexpected roster, session or timing in JOIN".into());
        }
        if let Some([partial, _]) = &remote_proofs {
            let element = consensus::ClientResponse::Element {
                element_type: 0,
                data: partial,
            };
            let mut bytes = vec![0; element.encoded_len()?];
            element.encode(&mut bytes)?;
            connection.write_all(&bytes).await?;
        }
        let insert = frame(&mut connection).await?;
        let ClientRequest::Insert {
            element_type: 0,
            data,
        } = ClientRequest::decode(&insert)?
        else {
            return Err("expected the complete INSERT".into());
        };
        let element = ipc::SignedElement::decryption(data)?;
        if element.peer()? != &local
            || element.ciphertext()? != &cipher
            || !matches!(
                ClientRequest::decode(&frame(&mut connection).await?)?,
                ClientRequest::Conclude
            )
        {
            return Err("expected the complete INSERT followed by CONCLUDE".into());
        }
        if let Some([_, partial]) = &remote_proofs {
            let element = consensus::ClientResponse::Element {
                element_type: 0,
                data: partial,
            };
            let mut bytes = vec![0; element.encoded_len()?];
            element.encode(&mut bytes)?;
            connection.write_all(&bytes).await?;
            connection.write_all(&bytes).await?;
        }
        let done = consensus::ClientResponse::Done;
        let mut bytes = vec![0; done.encoded_len()?];
        done.encode(&mut bytes)?;
        connection.write_all(&bytes).await?;
        expect_eof(connection).await
    });
    let mut rejected = Vec::new();
    let result = loop {
        match decrypt.progress().await? {
            Progress::Rejected { peer, reason } => rejected.push((peer, reason)),
            Progress::Done(outcome) => break outcome,
            _ => {}
        }
    };
    peer.await??;
    let report = decrypt
        .take_report()
        .ok_or("source owners did not retire")?;
    let (conclusion, verified, status, payload) = match case {
        Case::TwoOfTwo => (Conclusion::Decrypted, 2, 1, expected),
        Case::Insufficient => (Conclusion::InsufficientQuorum, 1, 0, [0; ipc::FIELD_BYTES]),
        Case::OneOfTwo => (Conclusion::Decrypted, 1, 1, expected),
        Case::InvalidShare | Case::InsufficientStorage => {
            return Err("rejected operation reached a response".into());
        }
    };
    let mut encoded = Zeroizing::new([0xff; ipc::DECRYPT_DONE_LEN]);
    let n = result.encode_response(encoded.as_mut())?;
    let ipc::Response::DecryptDone { success, plaintext } =
        ipc::Response::decode(Frame::decode(&encoded[..n])?)?
    else {
        return Err("expected a 782 response".into());
    };
    if report.conclusion != Some(conclusion)
        || result.conclusion() != conclusion
        || report.verified != verified
        || report.rejected != u64::try_from(rejected.len())?
        || !report.consensus_done
        || !report.conclude_written
        || report.contribution.is_none()
        || report.identity != local
        || !report.signed
        || report.consensus_loss.is_some()
        || report.cancelled
        || success != status
        || *plaintext != payload
    {
        return Err("decryption outcome, source receipts or 782 payload differ".into());
    }
    let failed_and_duplicate = [
        (Some(remote), math::Error::InvalidProof),
        (Some(remote), math::Error::Roster),
    ];
    let expected_rejections = if matches!(case, Case::TwoOfTwo) {
        failed_and_duplicate.as_slice()
    } else {
        &[]
    };
    if rejected != expected_rejections {
        return Err("invalid proof or duplicate changed the roster admission".into());
    }
    Ok(())
}

fn no_connection(listener: UnixListener) -> Result<(), TestError> {
    match listener.into_std()?.accept() {
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(()),
        _ => Err("rejected operation opened a CONSENSUS connection".into()),
    }
}

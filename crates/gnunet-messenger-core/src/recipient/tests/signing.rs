//! Detached signatures preserve the exact outgoing IPC frame.
use super::*;

#[test]
fn client_send_reuses_draft_after_refused_signature_results() -> Result<(), Error> {
    use wire::envelope::{HEADER_LEN, Kind, Signature};

    let local = identity(11)?;
    let wrong = identity(12)?;
    let public = local.public_key()?;
    let mut hpke = [0; 36];
    crypto::EcdheSecret::from_bytes([13; 32])
        .public_key()
        .encode_hpke(&mut hpke)?;
    let mut instance = Instance::new();
    let mut core = Core::new(&mut instance, Mode::Client, limits(), PROFILE)?;
    let (room, source) = open(&mut core, &local)?;
    let deadline = 10_000;
    let operation = core.prepare_join(source, hpke, 100, deadline)?;
    let work = core.take_work(room)?.ok_or(Fault::NotReady)?;
    let Work::Sign {
        binding,
        kind,
        public: signer,
        sender,
    } = work
    else {
        return Err(Fault::Conflict.into());
    };
    assert_eq!(binding.operation(), operation);
    assert_eq!((kind, signer, sender), (Kind::JOIN, public, LOCAL));
    let body = core.signing_body(binding)?;
    let body_ptr = body.as_ptr();
    let body_copy = Zeroizing::new(body.to_vec());
    let charge = core.charged_bytes();
    let tagged = crypto::signature::sign_digest(&local, binding.message())?;
    let signature = Signature::new(&tagged)?;
    let invalid = crypto::signature::sign_digest(&wrong, binding.message())?;
    assert_eq!(
        core.complete_signature(binding, Signature::new(&invalid)?, 100),
        Err(Error::Crypto(crypto::Error::Protocol(
            Fault::Authentication
        )))
    );
    let stale = Binding {
        message: [0; 64],
        ..binding
    };
    assert_eq!(
        core.complete_signature(stale, signature, 100),
        Err(Fault::StaleGeneration.into())
    );
    assert_eq!(
        core.complete_signature(binding, signature, deadline),
        Err(Fault::StaleGeneration.into())
    );
    while core.events.len() < core.events.capacity() {
        core.event(Event::OperationChanged(operation, OperationPhase::Prepared))?;
    }
    assert_eq!(
        core.complete_signature(binding, signature, 100),
        Err(Fault::WouldBlock.into())
    );
    assert_eq!(
        (
            core.can_complete_inline(&work),
            core.operation_phase(operation)?
        ),
        (false, OperationPhase::Taken)
    );
    assert_eq!(core.charged_bytes(), charge);
    let body = core.signing_body(binding)?;
    assert_eq!(body, body_copy.as_slice());
    assert_eq!(body.as_ptr(), body_ptr);

    assert!(core.pop_event().is_some());
    assert!(core.can_complete_inline(&work));
    core.limits.total_bytes = charge;
    core.complete_signature(binding, signature, 100)?;
    assert_eq!(core.charged_bytes(), charge);
    let Work::Wire {
        binding: written,
        purpose: NativePurpose::Send,
        encoding: Encoding::Ipc,
        frame,
    } = core.take_work(room)?.ok_or(Fault::NotReady)?
    else {
        return Err(Fault::Conflict.into());
    };
    assert_eq!(written.operation(), operation);
    let actual = client_send(&frame, &ROOM)?;
    let expected = signed(
        &local,
        &LOCAL,
        &[0; 64],
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&hpke)?,
        },
        0,
    )?;
    assert_eq!(actual, expected.expose());
    assert_eq!(actual[HEADER_LEN..].as_ptr(), body_ptr);
    Ok(())
}

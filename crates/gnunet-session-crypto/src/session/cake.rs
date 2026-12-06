//! CAKE traffic secrets and Finished keys.
use crate::{Prk, hkdf_extract};
use gnunet_hash::hmac512_parts;
use gnunet_types::Error;
use zeroize::Zeroizing;

/// Which official participant's traffic/Finished context is derived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Initiator labels start with `i`.
    Initiator,
    /// Responder labels start with `r`.
    Responder,
}
/// Extract the CAKE early secret and expand ETS using the64-byte transcript hash.
pub fn early(shared: &Prk, transcript: &[u8; 64]) -> Result<(Prk, Prk), Error> {
    let es = hkdf_extract(&[], &[shared.0.as_ref()]);
    let ets = es.derive(&[b"cake10", b"early data", transcript])?;
    Ok((es, ets))
}
/// CAKE HS = Extract(Expand(ES,cake10||derived), shared_ephemeral).
pub fn handshake(es: &Prk, shared_ephemeral: &Prk) -> Result<Prk, Error> {
    let derived = es.derive(&[b"cake10", b"derived"])?;
    Ok(hkdf_extract(
        derived.0.as_ref(),
        &[shared_ephemeral.0.as_ref()],
    ))
}
/// IHTS/RHTS with the original raw SHA512 transcript bytes.
pub fn handshake_traffic(hs: &Prk, transcript: &[u8; 64], role: Role) -> Result<Prk, Error> {
    hs.derive(&[
        b"cake10",
        match role {
            Role::Initiator => b"i hs traffic",
            Role::Responder => b"r hs traffic",
        },
        transcript,
    ])
}
/// CAKE MS = Extract(Expand(HS,cake10||derived), shared_initiator).
pub fn master(hs: &Prk, shared_initiator: &Prk) -> Result<Prk, Error> {
    let derived = hs.derive(&[b"cake10", b"derived"])?;
    Ok(hkdf_extract(
        derived.0.as_ref(),
        &[shared_initiator.0.as_ref()],
    ))
}
/// IATS/RATS initial application traffic with role-specific official context.
pub fn application_traffic(ms: &Prk, transcript: &[u8; 64], role: Role) -> Result<Prk, Error> {
    ms.derive(&[
        b"cake10",
        match role {
            Role::Initiator => b"i ap traffic",
            Role::Responder => b"r ap traffic",
        },
        transcript,
    ])
}
/// Advance only the secret bytes; epochs/replay/sequence authority belong to CORE.
pub fn next_application(old: &Prk) -> Result<Prk, Error> {
    old.derive(&[b"cake10", b"traffic upd"])
}
/// Finished is HMAC-SHA512 over transcript with a64-byte role-derived key.
pub fn finished(ms: &Prk, transcript: &[u8; 64], role: Role) -> Result<[u8; 64], Error> {
    let mut key = Zeroizing::new([0; 64]);
    ms.expand(
        &[
            b"cake10",
            match role {
                Role::Initiator => b"i finished",
                Role::Responder => b"r finished",
            },
        ],
        key.as_mut(),
    )?;
    Ok(*hmac512_parts(key.as_ref(), &[transcript]))
}

//! Export a verified HELLO and optionally request a new signature from PILS.
use super::super::{
    Failure, Instant, Output, Owners, RuntimeClock, Signals, URL_BYTES, Zeroizing, buffer,
    diagnostic, hello_limits, identity, output, pils,
};
use gnunet_hello::{AbsoluteTime, BLOCK_HEADER_LEN, Hello, HelloBuilder};
use gnunet_pils::client::{Completion, Inbound, KeyTarget};
use gnunet_wire::official::MAX_MESSAGE_SIZE;
use std::{ops::ControlFlow, sync::Arc};
fn encoded(hello: Hello<'_>, binary: bool) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let n = if binary {
        hello.message_len()?
    } else {
        hello.url_len()?
    };
    if n > if binary { MAX_MESSAGE_SIZE } else { URL_BYTES } {
        return Err("public HELLO output exceeds configured native/text width".into());
    }
    let mut out = buffer(n + usize::from(!binary))?;
    if binary {
        hello.encode_message(&mut out)?;
    } else {
        hello.write_url(&mut out[..n])?;
        out[n] = b'\n';
    }
    Ok(out)
}
pub(crate) async fn export<'id>(
    owners: &mut Owners<pils::Client<'id, 2>>,
    signals: &mut Signals,
    stdout: &mut Output,
    clock: &Arc<dyn RuntimeClock>,
    binary: bool,
    expiry: Option<u64>,
    until: Option<Instant>,
) -> Result<(), Failure> {
    let mut resolver_first = false;
    let original = loop {
        match identity::next(owners, signals, until, &mut resolver_first).await? {
            ControlFlow::Break(reason) => return Err(reason.into()),
            ControlFlow::Continue(pils::Progress::Inbound(Inbound::Identity {
                identity, ..
            })) => {
                break identity;
            }
            ControlFlow::Continue(pils::Progress::Inbound(Inbound::Complete(_))) => {
                return Err("unexpected crypto result on public-only PILS observation".into());
            }
            ControlFlow::Continue(_) => {}
        }
    };
    let client = &mut owners.client;
    let announced = client
        .announcement()
        .ok_or("current PILS announcement missing")?;
    if *announced.identity() != original {
        return Err("PILS identity event is not the current original source".into());
    }
    let block = announced.block();
    let limits = hello_limits();
    // Normalization only reorders NUL-delimited records. Reserve at most the
    // received address length, subject to the same limit as the parser.
    let address_bytes = block.len().saturating_sub(BLOCK_HEADER_LEN);
    let mut scratch = buffer(address_bytes.min(limits.maximum_address_bytes))?;
    let Some(relative) = expiry else {
        let hello = Hello::parse_block_borrowing(block, &mut scratch, limits)?;
        let bytes = encoded(hello, binary)?;
        return output(stdout, &bytes, &mut owners.resolver, signals, until).await;
    };
    let (builder, _) = HelloBuilder::from_block(block, &mut scratch, limits)?;
    let expiration =
        AbsoluteTime::from_micros(clock.sample()?.now.as_micros().saturating_add(relative));
    let request = client.sign_hello(&builder, expiration, KeyTarget::Exact(original))?;
    diagnostic(
        &owners.resolver.reports,
        format_args!(
            "actual PILS HELLO purpose7 admitted operation={request:?} epoch={:?}; no signature result yet",
            original.epoch()
        ),
    );

    // The same canonical addresses remain borrowed from scratch until the
    // original signature completes, even if a newer announcement arrives.
    loop {
        let event = match identity::next(owners, signals, until, &mut resolver_first).await? {
            ControlFlow::Break(reason) => return Err(reason.into()),
            ControlFlow::Continue(event) => event,
        };
        match event {
            pils::Progress::Inbound(Inbound::Identity { identity, .. }) => {
                if original.peer() != identity.peer() || original.epoch() != identity.epoch() {
                    return Err(
                        "original PILS signer source/key changed; original request is not replayed"
                            .into(),
                    );
                }
            }
            pils::Progress::Inbound(Inbound::Complete(completion)) => {
                match completion {
                    Completion::Signature {
                        operation,
                        peer,
                        signature,
                        announced,
                    } => {
                        if operation != request
                            || peer != original.peer()
                            || !announced.is_some_and(|source| {
                                source.peer() == peer && source.epoch() == original.epoch()
                            })
                        {
                            return Err(
                                "original PILS signature/source/signer binding refused".into()
                            );
                        }
                        let current = owners
                            .client
                            .identity()
                            .ok_or("PILS original signer no longer current")?;
                        if current.peer() != peer || current.epoch() != original.epoch() {
                            return Err("original PILS signer retired before export".into());
                        }
                        // The SDK verified the retained purpose bytes and original operation.
                        let bytes =
                            encoded(builder.with_signature(peer, signature, expiration), binary)?;
                        return output(stdout, &bytes, &mut owners.resolver, signals, until).await;
                    }
                    Completion::Failed {
                        operation,
                        kind,
                        reason,
                    } => {
                        return Err(format!(
                            "PILS operation {operation:?} {kind:?} failed: {reason:?}"
                        )
                        .into());
                    }
                    Completion::Decapsulated { .. } | Completion::Ecdh { .. } => {
                        return Err(
                            "unexpected non-signature completion on public HELLO export".into()
                        );
                    }
                }
            }
            pils::Progress::Lost { .. } => {
                return Err(
                    "original PILS signing MQ lost before result; no automatic sign replay".into(),
                );
            }
            _ => {}
        }
    }
}

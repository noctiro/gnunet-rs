//! Fitted PUT prefixes and their original recipient batch.

use super::{Packet, PacketBytes, PathInput, Pending, Prefix, SIGNATURE_SLOT, prefix::encode_wire};
use crate::{
    routing::Plan,
    service::{
        network::{Charge, Job, JobKind, Jobs, Peer, PutFrameLimit, PutId, jobs::JobSpan},
        payloads::{Payload, Payloads},
        reserved,
    },
};
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use gnunet_crypto::hash512;
use gnunet_types::Error;
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, Path, PutMessage, RouteOptions};

pub(in crate::service::network) struct PutFrame<'data> {
    message: PutMessage<'data>,
    wire_len: usize,
}

impl<'data> PutFrame<'data> {
    pub(in crate::service::network) fn new(
        mut message: PutMessage<'data>,
        limit: PutFrameLimit,
    ) -> Result<Self, Error> {
        message.sender_signature = message
            .options
            .contains(RouteOptions::RECORD_ROUTE)
            .then_some(&SIGNATURE_SLOT);
        fit_put(message, limit)
    }

    pub(in crate::service::network) const fn wire_len(&self) -> usize {
        self.wire_len
    }

    fn prefixes<'id>(
        &self,
        count: NonZeroUsize,
        route: Plan<Peer<'id>>,
        digest: Option<&[u8; 64]>,
    ) -> Result<Prefixes<'id>, Error> {
        let message = self.message;
        let len = self.wire_len - message.payload.len();
        if count.get() > 1 && message.sender_signature.is_none() {
            let wire = encode_wire(len, |wire| message.encode_prefix(wire))?;
            return Ok(Prefixes::Shared { route, wire });
        }

        let digest = message
            .sender_signature
            .map(|_| digest.copied().unwrap_or_else(|| hash512(message.payload)));
        let path = digest.as_ref().map(|digest| {
            PathInput::new(
                digest,
                message.expiration,
                message.truncated_peer,
                message.put_path,
                Path::empty(),
            )
        });
        let prefix = Prefix::encode(len, path, |slot, wire| {
            PutMessage {
                sender_signature: slot,
                ..message
            }
            .encode_prefix(wire)
        })?;
        if count.get() == 1 {
            let peer = route.selected().next().ok_or(Error::InvalidInput)?;
            return Ok(Prefixes::One(peer, prefix));
        }

        // Each successor seals its own signature slot. Copy the fitted template
        // while it still holds the common digest and predecessor.
        let mut copies = reserved(count.get())?;
        for (offset, peer) in route.selected().enumerate() {
            if offset == count.get() - 1 {
                copies.push((peer, prefix));
                break;
            }
            copies.push((peer, prefix.try_duplicate()?));
        }
        Ok(Prefixes::Recorded(copies))
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "The shared prefix keeps its bounded routing selection inline."
)]
enum Prefixes<'id> {
    One(Peer<'id>, Prefix),
    Shared {
        route: Plan<Peer<'id>>,
        wire: Vec<u8>,
    },
    Recorded(Vec<(Peer<'id>, Prefix)>),
}

/// Every recipient has a distinct job, but only recording requires a mutable copy.
pub(in crate::service::network) struct PutBatch<'id> {
    first: Job<'id>,
    span: JobSpan,
    charge: Charge,
    prefixes: Prefixes<'id>,
    wire_len: usize,
    options: RouteOptions,
    until: u64,
    put: Option<PutId<'id>>,
}

impl<'id> PutBatch<'id> {
    #[inline]
    pub(in crate::service::network) fn stage(
        frame: PutFrame<'_>,
        route: Plan<Peer<'id>>,
        first: Job<'id>,
        until: u64,
        put: Option<PutId<'id>>,
        digest: Option<&[u8; 64]>,
    ) -> Result<Self, Error> {
        let count = NonZeroUsize::new(route.len()).ok_or(Error::InvalidInput)?;
        let span = JobSpan::new(first.serial, count)?;
        let charge = Charge::frames(count.get(), frame.wire_len)?;
        let prefixes = frame.prefixes(count, route, digest)?;
        Ok(Self {
            first,
            span,
            charge,
            prefixes,
            wire_len: frame.wire_len,
            options: frame.message.options,
            until,
            put,
        })
    }

    pub(in crate::service::network) fn recipients(&self) -> (Job<'id>, NonZeroUsize) {
        (self.first, self.span.count())
    }

    pub(in crate::service::network) fn reserve(
        &self,
        pending: &mut Jobs<'id>,
    ) -> Result<(), Error> {
        if matches!(self.prefixes, Prefixes::Shared { .. }) {
            pending.reserve_shared(self.charge)
        } else {
            pending.reserve(self.charge)
        }
    }

    #[inline]
    pub(in crate::service::network) fn commit(
        self,
        pending: &mut Jobs<'id>,
        payloads: &mut Payloads,
        payload: &Payload,
        monitor: Option<Job<'id>>,
        serial: &mut u64,
    ) -> JobSpan {
        let mut build = |job, peer, bytes| {
            let frame = Packet {
                bytes,
                wire_len: self.wire_len,
                options: self.options,
            };
            let mut original = Pending::new(job, peer, JobKind::Put, frame, self.until);
            original.put = self.put;
            original.monitor = monitor;
            original.attach(payloads.retain(payload))
        };
        let job_at = |offset: usize| Job {
            // The full range was checked while staging.
            serial: self.first.serial + offset as u64,
            ..self.first
        };
        match self.prefixes {
            Prefixes::One(peer, prefix) => pending.append(
                build(
                    self.first,
                    peer,
                    PacketBytes::Split {
                        prefix,
                        payload: (),
                    },
                ),
                serial,
            ),
            Prefixes::Shared { route, wire } => {
                let recipients = route
                    .selected()
                    .enumerate()
                    .map(|(i, peer)| (job_at(i), peer));
                pending.append_shared(wire, recipients, serial, |job, peer, prefix| {
                    build(
                        job,
                        peer,
                        PacketBytes::SharedPrefix {
                            prefix,
                            payload: (),
                        },
                    )
                });
            }
            Prefixes::Recorded(prefixes) => {
                for (i, (peer, prefix)) in prefixes.into_iter().enumerate() {
                    pending.append(
                        build(
                            job_at(i),
                            peer,
                            PacketBytes::Split {
                                prefix,
                                payload: (),
                            },
                        ),
                        serial,
                    );
                }
            }
        }
        self.span
    }
}
// Fit the already validated metadata and unchanged payload before allocating
// a frame or asking PILS to sign. The original path need not fit u16 first.
fn fit_put(message: PutMessage<'_>, limit: PutFrameLimit) -> Result<PutFrame<'_>, Error> {
    let fixed = PutMessage {
        put_path: Path::empty(),
        ..message
    }
    .encoded_len()?;
    let full = fixed
        .checked_add(message.put_path.as_bytes().len())
        .ok_or(Error::Overflow)?;
    if full <= limit.bytes() {
        return Ok(PutFrame {
            message,
            wire_len: full,
        });
    }
    if !message.options.contains(RouteOptions::RECORD_ROUTE) {
        return Err(Error::TooLarge);
    }
    // A newly truncated path needs its own 32-byte boundary even if no
    // signed elements remain. An existing boundary is replaced, not doubled.
    let overhead = if message.truncated_peer.is_some() {
        0
    } else {
        32
    };
    let fixed = fixed.checked_add(overhead).ok_or(Error::Overflow)?;
    let available = limit.bytes().checked_sub(fixed).ok_or(Error::TooLarge)?;
    let keep = available / PATH_ELEMENT_LEN;
    let removed = message
        .put_path
        .len()
        .checked_sub(keep)
        .filter(|count| *count != 0)
        .ok_or(Error::InvalidInput)?;
    let cut = removed
        .checked_mul(PATH_ELEMENT_LEN)
        .ok_or(Error::Overflow)?;
    let path = message.put_path.as_bytes();
    // Path entries are signature64 || signer32. Retaining the last removed
    // signer preserves the first retained signature's original predecessor;
    // with zero retained entries it preserves the new sender's predecessor.
    let boundary: &[u8; 32] = path
        .get(cut.checked_sub(32).ok_or(Error::InvalidInput)?..cut)
        .ok_or(Error::InvalidInput)?
        .try_into()
        .map_err(|_| Error::InvalidInput)?;
    let suffix = Path::new(path.get(cut..).ok_or(Error::InvalidInput)?)?;
    let message = PutMessage {
        options: message.options | RouteOptions::TRUNCATED,
        truncated_peer: Some(boundary),
        put_path: suffix,
        ..message
    };
    Ok(PutFrame {
        message,
        wire_len: fixed + suffix.as_bytes().len(),
    })
}

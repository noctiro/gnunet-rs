//! Admission of verified, immutable CORE HELLOs to the original PEERSTORE job.

use super::{Job, KEY, Port, SUBSYSTEM, Stage, temporary};
use crate::{Bound, Error, Event, Fault, bound, core, ps};
use gnunet_resources::try_reserve_bounded_deque;
use gnunet_topology::VerifiedFrame;
use tokio::time::Instant;

pub(super) struct Incoming<'id> {
    message: core::Message,
    receipt: Receipt<'id>,
}

pub(super) struct Receipt<'id> {
    pub(super) epoch: core::ConnectionEpoch<'id>,
    pub(super) sender: [u8; 32],
    pub(super) peer: [u8; 32],
    pub(super) expiry: u64,
    pub(super) bound: Bound,
}

impl<'id> Port<'id> {
    pub(crate) fn receive(
        &mut self,
        message: core::Message,
        epoch: core::ConnectionEpoch<'id>,
        sender: [u8; 32],
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        if self.pending.len() == self.limits.incoming {
            observe(Event::Capacity("incoming HELLO add"));
            return Ok(());
        }
        let Ok(frame) = VerifiedFrame::verify(
            message.as_ref(),
            &mut self.scratch,
            self.limits.hello,
            self.limits.profile,
            now,
        ) else {
            observe(Event::Lost("rejected unverified/expired CORE HELLO"));
            return Ok(());
        };
        let verified = frame.verified();
        let peer = *verified.hello().peer().as_bytes();
        let expiry = verified.hello().expiration().as_micros();
        let coverage = verified.coverage();
        let mut bound = bound(now, self.limits.operation)?;
        bound.until = bound.until.min(expiry);
        try_reserve_bounded_deque(&mut self.pending, self.limits.incoming, 1)?;
        self.pending.push_back(Incoming {
            message,
            receipt: Receipt {
                epoch,
                sender,
                peer,
                expiry,
                bound,
            },
        });
        observe(Event::Hello(peer, coverage));
        Ok(())
    }

    pub(crate) fn admit_incoming(&mut self, now: u64) -> Result<bool, Error> {
        if self.job.is_some() {
            return Ok(false);
        }
        let Some(input) = self.pending.front().map(|input| &input.receipt) else {
            return Ok(false);
        };
        // The immutable frame has already been verified. Recheck the original
        // time bound, which is capped by the authenticated HELLO expiration.
        if now >= input.bound.until || Instant::now() >= input.bound.hard {
            let _discarded = self.pending.pop_front();
            return Ok(true);
        }
        let op = match self.client.iterate(
            ps::Filter {
                peer: Some(input.peer),
                subsystem: Some(SUBSYSTEM),
                key: Some(KEY),
            },
            input.bound.until,
        ) {
            Ok(op) => op,
            Err(e) if temporary(&e) => return Ok(false),
            Err(ps::Error::Protocol(Fault::Deadline)) => {
                let _discarded = self.pending.pop_front();
                return Ok(true);
            }
            Err(e) => return Err(e.into()),
        };
        let Incoming { message, receipt } = self.pending.pop_front().ok_or(Fault::Stale)?;
        self.job = Some(Job {
            input: receipt,
            stage: Stage::Iterating {
                operation: op,
                message,
            },
            last: op,
            epoch: None,
            grant: false,
            drain: None,
            retired: false,
        });
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EndpointSource, Limits};
    use gnunet_client::core::CoreClient;
    use gnunet_crypto::EddsaPrivateKey;
    use gnunet_hello::{AbsoluteTime, HelloBuilder, SignatureCoverage};

    fn signed(limits: Limits, expiry: u64) -> Result<core::Message, Error> {
        let mut addresses = [0; 64];
        let mut builder = HelloBuilder::new(&mut addresses, limits.hello);
        builder.add_address(b"a://hello")?;
        let hello = builder.sign(
            &EddsaPrivateKey::from_seed([3; 32]),
            AbsoluteTime::from_micros(expiry),
            limits.profile,
        )?;
        let mut bytes = vec![0; 512];
        let size = hello.encode_message(&mut bytes)?;
        bytes.truncate(size);
        Ok(core::Message::try_from_owned(bytes).map_err(|rejected| rejected.reason)?)
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Check signed frame ownership and original admission under backpressure"
    )]
    fn original_hello_survives_refusal_until_admission_or_authenticated_expiry() -> Result<(), Error>
    {
        let mut core_owner = core::Instance::new();
        let mut pure =
            CoreClient::<2, 1>::new(&mut core_owner, core::ClassOrder::Little, 0, &[16])?;
        let (epoch, _) = pure.begin(&mut [0; 16])?;
        let mut general = ps::Instance::new();
        let mut monitor = ps::Instance::new();
        let source = EndpointSource::unix(std::env::temp_dir().join("topology-unopened-test.sock"));
        let now = source.clock().sample()?.now.as_micros();
        let limits = Limits {
            incoming: 2,
            ..Limits::default()
        };
        let mut port = Port::new(&mut general, &mut monitor, source, limits)?;
        let earlier = now.checked_sub(1_000_000).ok_or(Fault::Overflow)?;
        port.receive(signed(limits, now)?, epoch, [0; 32], earlier, &mut |_| {})?;
        assert!(port.admit_incoming(earlier)?);
        assert!(port.pending.is_empty() && port.job.is_none());

        let busy = port.client.iterate(
            ps::Filter {
                peer: None,
                subsystem: Some(SUBSYSTEM),
                key: Some(KEY),
            },
            now + 10_000_000,
        )?;
        let expiry = now + 1_000_000;
        let first = signed(limits, expiry)?;
        let first_ptr = first.as_ref().as_ptr();
        let second = signed(limits, now + 10_000_000)?;
        let second_ptr = second.as_ref().as_ptr();
        let mut observed = 0;
        let mut observe = |event| {
            if matches!(event, Event::Hello(_, SignatureCoverage::MetadataOnly)) {
                observed += 1;
            }
        };
        port.receive(first, epoch, [1; 32], now, &mut observe)?;
        port.receive(second, epoch, [2; 32], now, &mut observe)?;
        assert_eq!(observed, 2);

        assert!(!port.admit_incoming(now)?);
        assert_eq!(
            port.pending
                .front()
                .map(|input| input.message.as_ref().as_ptr()),
            Some(first_ptr)
        );
        assert!(port.admit_incoming(expiry)?);
        assert_eq!(
            port.pending
                .front()
                .map(|input| input.message.as_ref().as_ptr()),
            Some(second_ptr)
        );
        assert!(matches!(port.client.cancel(busy)?, ps::Cancel::Unsent));
        while port.client.next_event().is_some() {}

        assert!(port.admit_incoming(expiry)?);
        let job = port.job.as_ref().ok_or(Fault::NotReady)?;
        let Stage::Iterating { message, .. } = &job.stage else {
            return Err(Fault::NotReady.into());
        };
        assert_eq!(message.as_ref().as_ptr(), second_ptr);
        assert_eq!(job.input.epoch, epoch);
        assert_eq!(job.input.sender, [2; 32]);
        assert_eq!(job.input.bound.until, now + 10_000_000);
        Ok(())
    }
}

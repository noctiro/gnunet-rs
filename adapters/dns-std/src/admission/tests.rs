//! DNSSTUB slot sampling and admission failures.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Admission regressions assert the exact chosen slot and original request state."
)]

use super::*;
use gnunet_dnsstub::{DnsStub, SELECTION_ATTEMPTS};
use std::net::{Ipv4Addr, SocketAddr};

fn configured<const R: usize>() -> Result<HeapDnsStub<R, 64, 1>, Error> {
    let mut core = DnsStub::start_heap(R)?;
    core.add_dns_sa(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)))?;
    Ok(core)
}

#[test]
fn biased_residues_are_rejected_across_entropy_fills() -> Result<(), HostError> {
    let mut core = configured::<10>()?;
    let mut draws = [0_u32, 1, 5, 6, 10].into_iter();
    let result = resolve_with(&mut core, b"query", MonoInstant(0), |dest| {
        for word in dest.as_chunks_mut::<WORD_BYTES>().0 {
            let draw = draws.next().ok_or(getrandom::Error::UNEXPECTED)?;
            *word = draw.to_ne_bytes();
        }
        Ok(())
    })?;
    // 2^32 mod 10 is 6. The smaller draws do not select a slot.
    assert_eq!(result.request.resource_id().index, 6);
    assert_eq!(draws.next(), None);
    Ok(())
}

#[test]
fn full_pool_uses_original_final_probe_without_one_fill_per_draw() -> Result<(), HostError> {
    const SLOTS: usize = 16;
    let mut core = configured::<SLOTS>()?;
    let mut normal_bytes = 0;
    let first = resolve_with(&mut core, b"first", MonoInstant(0), |dest| {
        normal_bytes += dest.len();
        dest.fill(0);
        Ok(())
    })?;
    assert_eq!(first.request.resource_id().index, 0);
    assert_eq!(
        normal_bytes, WORD_BYTES,
        "initial probe needs just one word"
    );
    for index in 1..SLOTS {
        let result = core.resolve(b"occupied", MonoInstant(0), |_| Ok(index as u32))?;
        assert!(result.evicted.is_none());
    }

    let mut fills = 0;
    let mut draw = 0_u32;
    let result = resolve_with(&mut core, b"replacement", MonoInstant(1), |dest| {
        fills += 1;
        assert!(dest.len() <= BATCH_WORDS * WORD_BYTES);
        for word in dest.as_chunks_mut::<WORD_BYTES>().0 {
            *word = draw.to_ne_bytes();
            draw += 1;
        }
        Ok(())
    })?;
    let selected = ((SELECTION_ATTEMPTS - 1) % SLOTS) as u32;
    assert_eq!(
        result.evicted.map(|id| id.resource_id().index),
        Some(selected)
    );
    assert_eq!(result.request.resource_id().index, selected);
    assert!(fills <= 8, "full pool needed {fills} entropy fills");
    assert_eq!(core.query(result.request)?, b"replacement");
    assert_eq!(core.query(first.request)?, b"first");
    Ok(())
}

#[test]
fn entropy_failure_during_refill_does_not_retire_the_original_request() -> Result<(), HostError> {
    let mut core = configured::<1>()?;
    let before = core
        .resolve(b"original", MonoInstant(3), |_| Ok(0))?
        .request;
    let mut fills = 0;
    let result = resolve_with(&mut core, b"refused", MonoInstant(5), |dest| {
        fills += 1;
        if fills == 2 {
            return Err(getrandom::Error::UNEXPECTED);
        }
        dest.fill(0);
        Ok(())
    });
    assert!(matches!(
        result,
        Err(HostError::Entropy(getrandom::Error::UNEXPECTED))
    ));
    assert_eq!(core.query(before)?, b"original");
    assert_eq!(core.next_wakeup(), Some(MonoInstant(3)));
    let after = core.resolve(b"accepted", MonoInstant(5), |_| Ok(0))?;
    assert_eq!(after.evicted, Some(before));
    assert_eq!(
        after.request.resource_id().generation,
        before.resource_id().generation + 1
    );
    Ok(())
}

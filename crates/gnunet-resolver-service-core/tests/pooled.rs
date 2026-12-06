//! Actual borrowed-storage/effect ownership, separate from copied-observation tests.
mod support;
use gnunet_client::resolver::{Family, Request, WireId};
use gnunet_dns::{AbsoluteTime, Error, Idna, Name, Packet, RData, Record, Type};
use gnunet_dnsstub::DnsStub;
use gnunet_resolver_service_core::{
    owner::{self as real, Effect, Evaluation, Payload, Resolver, SystemAnswer},
    storage::{Limits, TextScratch},
};
use gnunet_types::MonoInstant;
use std::net::{Ipv4Addr, Ipv6Addr};
use support::{Memory, Store};
struct AsciiFixture;
impl Idna for AsciiFixture {
    fn to_ascii(&self, b: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        if !b.is_ascii() {
            return Err(Error::Unavailable);
        }
        if b.len() > out.len() {
            return Err(Error::Capacity);
        }
        out[..b.len()].copy_from_slice(b);
        Ok(b.len())
    }
    fn to_unicode_label(&self, b: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        self.to_ascii(b, out)
    }
}
fn record(data: &'static [u8], expiry: u64) -> Result<Record<'static>, Error> {
    Ok(Record {
        name: Name::from_wire(b"\x01q\0")?,
        kind: Type(1),
        class: 7,
        expiration: AbsoluteTime::from_micros(expiry),
        data: RData::Raw(data),
    })
}
fn start<'a, I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
    c: &mut Resolver<'a>,
    s: &mut real::Scratch<'a>,
    stub: &mut DnsStub<8, 271, 1>,
    client: real::ClientId,
    req: Request<'_>,
    p: &mut Evaluation<'_, I, R>,
    slot: u32,
) -> Result<(real::LookupId, gnunet_dnsstub::RequestId, [u8; 2]), Error> {
    let id = c.request(s, client, req, p)?.ok_or(Error::NotReady)?;
    let t = c.take_effect()?.ok_or(Error::NotReady)?;
    let bytes = match c.effect(t)? {
        Effect::StartQuery(q) => {
            assert_eq!(q.lookup, id);
            q.bytes.to_vec()
        }
        _ => return Err(Error::Malformed),
    };
    let a = stub.resolve(&bytes, p.mono, |_| Ok(slot))?;
    let token = a.request;
    c.query_admitted(id, a)?;
    c.release_effect(t)?;
    Ok((id, token, [bytes[0], bytes[1]]))
}
fn cancel_head(c: &mut Resolver<'_>, stub: &mut DnsStub<8, 271, 1>) -> Result<(), Error> {
    let t = c.take_effect()?.ok_or(Error::NotReady)?;
    let token = match c.effect(t)? {
        Effect::CancelQuery(token) => token,
        _ => return Err(Error::Malformed),
    };
    stub.resolve_cancel(token)?;
    c.release_effect(t)
}

#[test]
fn disconnect_releases_shared_cache_pins_and_preserves_other_client_lease() -> Result<(), Error> {
    let mut memory = Memory::<255, 64>::new([2, 2, 0, 2, 2, 8], 4, 4096)?;
    let (mut core, mut scratch, _) = memory.raw_views(1)?;
    let remaining = core.connect()?;
    let departing = core.connect()?;
    let mut work = [0; 255];
    let mut wire = [0; 255];
    let mut random = |_| Ok(1);
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut random,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let request = |tag| Request::forward(WireId([tag; 4]), Family::V4, b"q");
    core.request(&mut scratch, remaining, request(1)?, &mut eval)?
        .ok_or(Error::NotReady)?;
    let start = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(start)? else {
        return Err(Error::Malformed);
    };
    let dns_id = [query.bytes[0], query.bytes[1]];
    let native = core.query_admitted_native(start)?;
    core.release_effect(start)?;
    let answers = [record(&[192, 0, 2, 8], 100)?];
    let response = Packet::new(dns_id, 0x8180, &[], &answers, &[], &[]);
    core.native_dns_result(&mut scratch, native, response, &mut eval)?;
    let cancel = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(cancel)?, Effect::CancelNativeDns(native));
    core.release_effect(cancel)?;
    let held = core.take_effect()?.ok_or(Error::NotReady)?;
    for tag in [2, 3] {
        assert!(
            core.request(&mut scratch, departing, request(tag)?, &mut eval)?
                .is_none()
        );
    }
    assert!(
        core.request(&mut scratch, remaining, request(4)?, &mut eval)?
            .is_none()
    );
    core.disconnect(departing)?;

    assert!(core.owns_client(remaining));
    assert!(!core.owns_client(departing));
    assert_eq!(core.take_effect()?, Some(held));
    for (tag, payload) in [
        (1, Payload::Raw(&[192, 0, 2, 8])),
        (1, Payload::End),
        (4, Payload::Raw(&[192, 0, 2, 8])),
        (4, Payload::End),
    ] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(
            core.effect(ticket)?,
            Effect::Output(real::Output {
                client: remaining,
                wire_id: WireId([tag; 4]),
                payload,
            })
        );
        core.release_effect(ticket)?;
    }
    assert!(core.take_effect()?.is_none());
    core.replace_upstreams(&mut scratch, false)?;
    assert_eq!(core.cache().live_bytes(), 0);
    Ok(())
}

#[test]
fn native_dns_owns_exact_any_phase_and_emits_original_terminal_response() -> Result<(), Error> {
    let mut memory = Memory::<1024, 8192>::new([2, 2, 1, 2, 2, 8], 32, 8192)?;
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let blocked = core.connect()?;
    let ready = |candidate| candidate != blocked;
    core.load_machine_files(&mut scratch, b"192.0.2.8 static-test\n", b"")?;
    let mut work = [0; 1024];
    let mut wire = [0; 255];
    // Repeat the DNS transaction ID to verify the native generation matters.
    let mut random = |_| Ok(1);
    let mut eval = Evaluation {
        mono: MonoInstant(1),
        utc: AbsoluteTime::from_micros(1),
        idna: &AsciiFixture,
        random: &mut random,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let other_wire = WireId([1, 3, 2, 4]);
    core.request(
        &mut scratch,
        blocked,
        Request::forward(other_wire, Family::V4, b"static-test")?,
        &mut eval,
    )?;
    let wire_id = WireId([4, 3, 2, 1]);
    let lookup = core
        .request(
            &mut scratch,
            client,
            Request::forward(wire_id, Family::Any, b"q")?,
            &mut eval,
        )?
        .ok_or(Error::NotReady)?;
    let ticket = core
        .take_effect_with_output(ready)?
        .ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(query.kind, 1);
    let first_bytes = query.bytes.to_vec();
    let id = [query.bytes[0], query.bytes[1]];
    let first = core.query_admitted_native(ticket)?;
    assert_eq!(core.lookup_stub(lookup)?, None);
    // Keep the admitted A start leased while checking the response and queuing AAAA.
    core.copy_logical_state_to(&mut scratch)?;
    core.copy_logical_state_to(&mut checkpoint)?;
    let wrong_id = [id[0], id[1] ^ 1];
    let stray = Packet::new(wrong_id, 0, &[], &[], &[], &[]);
    assert_eq!(
        core.native_dns_result(&mut scratch, first, stray, &mut eval)?,
        real::Disposition::Ignored
    );
    assert!(
        scratch == checkpoint,
        "a mismatched DNS ID must not stage state"
    );
    assert_eq!(core.tick(&mut scratch, eval.mono)?, 0);
    assert!(scratch == checkpoint, "an early tick must not stage state");
    let ipv4 = [record(&[127, 0, 0, 1], 1_000)?];
    let packet = Packet::new(id, 0, &[], &ipv4, &[], &[]);
    assert_eq!(
        core.native_dns_result(&mut scratch, first, packet, &mut eval)?,
        real::Disposition::AwaitingAaaa
    );
    assert_eq!(core.take_effect()?, Some(ticket));
    assert!(matches!(
        core.effect(ticket)?,
        Effect::StartQuery(query) if query.kind == 1 && query.bytes == first_bytes
    ));
    assert_eq!(core.query_admitted_native(ticket), Err(Error::InvalidInput));
    core.release_effect(ticket)?;
    assert_eq!(core.effect(ticket), Err(Error::StaleGeneration));
    let cancel = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(cancel)?, Effect::CancelNativeDns(first));
    core.release_effect(cancel)?;

    let ticket = core
        .take_effect_with_output(ready)?
        .ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(query.kind, 28);
    assert_eq!(&query.bytes[..2], &id);
    assert_eq!(&query.bytes[query.bytes.len() - 4..], b"\0\x1c\0\x01");
    let second = core.query_admitted_native(ticket)?;
    assert_ne!(first, second);
    core.release_effect(ticket)?;
    assert_eq!(
        core.native_dns_result(&mut scratch, first, packet, &mut eval),
        Err(Error::StaleGeneration)
    );

    // Make the A bucket the oldest with no free record slots before AAAA arrives.
    let victim_wire = WireId([5, 5, 5, 5]);
    core.request(
        &mut scratch,
        client,
        Request::forward(victim_wire, Family::V4, b"other")?,
        &mut eval,
    )?
    .ok_or(Error::NotReady)?;
    let ticket = core
        .take_effect_with_output(ready)?
        .ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    let victim_id = [query.bytes[0], query.bytes[1]];
    let victim = core.query_admitted_native(ticket)?;
    core.release_effect(ticket)?;
    // The record's owner is q, so the other bucket produces only END.
    assert_eq!(
        core.native_dns_result(
            &mut scratch,
            victim,
            Packet::new(victim_id, 0, &[], &ipv4, &[], &[]),
            &mut eval,
        )?,
        real::Disposition::Completed
    );
    let cancel = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(cancel)?, Effect::CancelNativeDns(victim));
    core.release_effect(cancel)?;
    let end = core
        .take_effect_with_output(ready)?
        .ok_or(Error::NotReady)?;
    assert!(
        matches!(core.effect(end)?, Effect::Output(output) if output.wire_id == victim_wire && output.payload == Payload::End)
    );
    core.release_effect(end)?;
    assert_eq!(
        (core.cache().bucket_count(), core.cache().record_count()),
        (2, 2)
    );

    let ipv6 = [Record {
        kind: Type(28),
        data: RData::Raw(&[6; 16]),
        ..record(&[], 1_000)?
    }];
    assert_eq!(
        core.native_dns_result(
            &mut scratch,
            second,
            Packet::new(id, 0, &[], &ipv6, &[], &[]),
            &mut eval
        )?,
        real::Disposition::Completed
    );
    assert_eq!(
        (core.cache().bucket_count(), core.cache().record_count()),
        (1, 2)
    );
    let cancel = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(cancel)?, Effect::CancelNativeDns(second));
    core.release_effect(cancel)?;

    let mut widths = [false; 2];
    for _ in 0..2 {
        let ticket = core
            .take_effect_with_output(ready)?
            .ok_or(Error::NotReady)?;
        let Effect::Output(output) = core.effect(ticket)? else {
            return Err(Error::Conflict);
        };
        assert_eq!(output.wire_id, wire_id);
        match output.payload {
            Payload::Raw(bytes) if bytes == [127, 0, 0, 1] => widths[0] = true,
            Payload::Raw(bytes) if bytes == [6; 16] => widths[1] = true,
            _ => return Err(Error::Malformed),
        }
        core.release_effect(ticket)?;
    }
    assert_eq!(widths, [true; 2]);
    let ticket = core
        .take_effect_with_output(ready)?
        .ok_or(Error::NotReady)?;
    assert!(
        matches!(core.effect(ticket)?, Effect::Output(output) if output.wire_id == wire_id && output.payload == Payload::End)
    );
    core.release_effect(ticket)?;
    assert!(core.take_effect_with_output(ready)?.is_none());
    for payload in [Payload::Raw(&[192, 0, 2, 8]), Payload::End] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(
            core.effect(ticket)?,
            Effect::Output(output)
                if output.client == blocked && output.wire_id == other_wire && output.payload == payload
        ));
        core.release_effect(ticket)?;
    }
    assert!(core.take_effect()?.is_none());
    Ok(())
}

fn admit_native<'a>(
    core: &mut Resolver<'a>,
    stage: &mut real::Scratch<'a>,
    client: real::ClientId,
    request: Request<'_>,
    eval: &mut Evaluation<'_, AsciiFixture, impl FnMut(u32) -> Result<u32, Error>>,
) -> Result<(real::NativeDnsId, [u8; 2]), Error> {
    let lookup = core
        .request(stage, client, request, eval)?
        .ok_or(Error::NotReady)?;
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(query.lookup, lookup);
    let id = [query.bytes[0], query.bytes[1]];
    let native = core.query_admitted_native(ticket)?;
    core.release_effect(ticket)?;
    Ok((native, id))
}

#[test]
fn appended_packet_preserves_the_cache_and_retries_when_end_does_not_fit() -> Result<(), Error> {
    let mut memory = Memory::<255, 64>::new([1, 3, 0, 2, 4, 4], 8, 4096)?;
    let (mut core, mut stage, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let mut work = [0; 255];
    let mut wire = [0; 255];
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut |_| Ok(1),
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let victim = Request::forward(WireId([1; 4]), Family::V4, b"victim")?;
    let (native, id) = admit_native(&mut core, &mut stage, client, victim, &mut eval)?;
    let old = [Record {
        name: Name::from_wire(b"\x06victim\0")?,
        ..record(&[1; 4], 0)?
    }];
    core.native_dns_result(
        &mut stage,
        native,
        Packet::new(id, 0, &[], &old, &[], &[]),
        &mut eval,
    )?;
    while let Some(ticket) = core.take_effect()? {
        core.release_effect(ticket)?;
    }

    let earlier = Request::forward(WireId([2; 4]), Family::V4, b"q")?;
    let newer = Request::forward(WireId([3; 4]), Family::V4, b"q")?;
    let (early_native, early_dns) =
        admit_native(&mut core, &mut stage, client, earlier, &mut eval)?;
    let (native, id) = admit_native(&mut core, &mut stage, client, newer, &mut eval)?;
    let old = [record(&[2; 4], u64::MAX)?];
    core.native_dns_result(
        &mut stage,
        early_native,
        Packet::new(early_dns, 0, &[], &old, &[], &[]),
        &mut eval,
    )?;
    while let Some(ticket) = core.take_effect()? {
        core.release_effect(ticket)?;
    }

    // The expired bucket frees a recyclable row. Its next start occupies the
    // ordinary slot that the pending three rows and END would otherwise fit.
    eval.utc = AbsoluteTime::from_micros(1);
    let unrelated = core
        .request(&mut stage, client, victim, &mut eval)?
        .ok_or(Error::NotReady)?;
    assert_eq!(core.cache().record_count(), 1);
    core.copy_logical_state_to(&mut checkpoint)?;
    core.copy_logical_state_to(&mut stage)?;
    let answer = [record(&[3; 4], u64::MAX)?];
    let additional = [record(&[4; 4], 1)?];
    let packet = Packet::new(id, 0, &[], &answer, &[], &additional);
    assert_eq!(
        core.native_dns_result(&mut stage, native, packet, &mut eval),
        Err(Error::Capacity)
    );
    assert!(core == checkpoint);
    assert!(stage == checkpoint);

    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(core.effect(ticket)?, Effect::StartQuery(query) if query.lookup == unrelated));
    core.query_unavailable(unrelated)?;
    core.release_effect(ticket)?;
    assert_eq!(
        core.native_dns_result(&mut stage, native, packet, &mut eval)?,
        real::Disposition::Completed
    );
    assert!(stage == checkpoint);
    assert_eq!(core.cache().record_count(), 3);

    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(ticket)?, Effect::CancelNativeDns(native));
    core.release_effect(ticket)?;
    let replies = |core: &mut Resolver<'_>, addresses: &[[u8; 4]]| -> Result<(), Error> {
        for payload in addresses
            .iter()
            .map(|address| Payload::Raw(address))
            .chain([Payload::End])
        {
            let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
            assert!(
                matches!(core.effect(ticket)?, Effect::Output(row) if row.wire_id == newer.id() && row.payload == payload)
            );
            core.release_effect(ticket)?;
        }
        assert_eq!(core.take_effect()?, None);
        Ok(())
    };
    replies(&mut core, &[[4; 4], [3; 4], [2; 4]])?;

    // The appended row is live through its expiration instant. Immediately
    // afterward the same bucket still answers from the remaining rows.
    eval.utc = AbsoluteTime::from_micros(2);
    assert_eq!(core.request(&mut stage, client, newer, &mut eval)?, None);
    assert_eq!(core.cache().record_count(), 2);
    replies(&mut core, &[[3; 4], [2; 4]])
}

#[test]
fn bucket_replacement_waits_for_reply_space_and_preserves_a_leased_victim_row() -> Result<(), Error>
{
    let mut memory = Memory::<255, 16>::new([1, 2, 0, 1, 3, 3], 8, 4096)?;
    let (mut core, mut stage, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut |_| Ok(1),
        text: TextScratch {
            work: &mut [0; 255],
            wire_name: &mut [0; 255],
        },
    };
    let old = Request::forward(WireId([1; 4]), Family::V4, b"q")?;
    let new = Request::forward(WireId([2; 4]), Family::V4, b"new")?;
    let (native, id) = admit_native(&mut core, &mut stage, client, old, &mut eval)?;
    let old_rows = [record(&[1; 4], u64::MAX)?];
    core.native_dns_result(
        &mut stage,
        native,
        Packet::new(id, 0, &[], &old_rows, &[], &[]),
        &mut eval,
    )?;
    while let Some(ticket) = core.take_effect()? {
        core.release_effect(ticket)?;
    }

    let (native, id) = admit_native(&mut core, &mut stage, client, new, &mut eval)?;
    assert_eq!(core.request(&mut stage, client, old, &mut eval)?, None);
    let new_rows = [Record {
        name: Name::from_wire(b"\x03new\0")?,
        ..record(&[2; 4], u64::MAX)?
    }];
    let packet = Packet::new(id, 0, &[], &new_rows, &[], &[]);
    core.copy_logical_state_to(&mut checkpoint)?;
    assert_eq!(
        core.native_dns_result(&mut stage, native, packet, &mut eval),
        Err(Error::Capacity)
    );
    assert!(core == checkpoint);

    let held = core.take_effect()?.ok_or(Error::NotReady)?;
    core.copy_logical_state_to(&mut checkpoint)?;
    assert!(stage != checkpoint);
    assert_eq!(
        core.native_dns_result(&mut stage, native, packet, &mut eval)?,
        real::Disposition::Completed
    );
    assert!(stage != checkpoint);
    assert_eq!(
        (core.cache().bucket_count(), core.cache().record_count()),
        (1, 1)
    );
    assert!(matches!(
        core.effect(held)?,
        Effect::Output(row) if row.wire_id == old.id() && row.payload == Payload::Raw(&[1; 4])
    ));
    core.release_effect(held)?;

    let cancel = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(cancel)?, Effect::CancelNativeDns(native));
    core.release_effect(cancel)?;
    for (wire, payload) in [
        (old.id(), Payload::End),
        (new.id(), Payload::Raw(&[2; 4])),
        (new.id(), Payload::End),
    ] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(
            matches!(core.effect(ticket)?, Effect::Output(row) if row.wire_id == wire && row.payload == payload)
        );
        core.release_effect(ticket)?;
    }
    assert_eq!(core.take_effect()?, None);
    Ok(())
}

#[test]
fn deadline_order_survives_out_of_order_admission_and_slot_reuse() -> Result<(), Error> {
    fn admit<'a>(
        core: &mut Resolver<'a>,
        stage: &mut real::Scratch<'a>,
        client: real::ClientId,
        tag: u8,
        at: u64,
    ) -> Result<real::LookupId, Error> {
        let request = Request::reverse(WireId([tag; 4]), Ipv4Addr::LOCALHOST.into());
        let lookup = core
            .request_system(stage, client, request, MonoInstant(at))?
            .ok_or(Error::NotReady)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(
            matches!(core.effect(ticket)?, Effect::StartSystemQuery(query) if query.lookup == lookup)
        );
        core.system_admitted(lookup)?;
        core.release_effect(ticket)?;
        Ok(lookup)
    }

    let mut memory = Memory::<255, 64>::new([1, 4, 0, 2, 2, 4], 8, 4096)?;
    let (mut core, mut stage, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let middle = admit(&mut core, &mut stage, client, 1, 20)?;
    let first_equal = admit(&mut core, &mut stage, client, 2, 30)?;
    let earliest = admit(&mut core, &mut stage, client, 3, 10)?;
    let second_equal = admit(&mut core, &mut stage, client, 4, 30)?;
    assert_eq!(core.lookup_count(), 4);

    core.system_result(&mut stage, middle, [])?;
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(core.effect(ticket)?, Effect::Output(row)
        if row.wire_id == WireId([1; 4]) && row.payload == Payload::End));
    core.release_effect(ticket)?;
    let last_equal = admit(&mut core, &mut stage, client, 5, 30)?;
    assert_eq!(middle.resource_id().index, last_equal.resource_id().index);
    assert_eq!(core.lookup_deadline(middle), Err(Error::StaleGeneration));

    core.copy_logical_state_to(&mut checkpoint)?;
    assert!(core == checkpoint);
    let end = real::DNS_TIMEOUT;
    assert_eq!(core.tick(&mut stage, MonoInstant(end + 9))?, 0);
    let expected = [
        (earliest, 3, 10),
        (first_equal, 2, 30),
        (second_equal, 4, 30),
        (last_equal, 5, 30),
    ];
    for (lookup, tag, at) in expected {
        assert_eq!(core.next_wakeup(), Some(MonoInstant(end + at)));
        assert_eq!(core.tick(&mut stage, MonoInstant(end + at))?, 1);
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(core.effect(ticket)?, Effect::CancelSystemQuery(lookup));
        core.release_effect(ticket)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(core.effect(ticket)?, Effect::Output(row)
            if row.wire_id == WireId([tag; 4]) && row.payload == Payload::End));
        core.release_effect(ticket)?;
    }
    assert_eq!(core.next_wakeup(), None);
    assert_eq!(core.lookup_count(), 0);
    Ok(())
}

#[test]
fn timeout_revokes_both_dns_starts_and_appends_end_after_queued_output() -> Result<(), Error> {
    // One lookup and two packet slots: the next lookup needs both of them again.
    let mut memory = Memory::<255, 64>::new([1, 1, 0, 2, 2, 2], 8, 4096)?;
    let (mut core, mut scratch, _) = memory.raw_views(1)?;
    let client = core.connect()?;
    let mut work = [0; 255];
    let mut wire = [0; 255];
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut |_| Ok(1),
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    for generation in 0..2 {
        let any = WireId([1, 0, 0, generation]);
        let earlier = WireId([2, 0, 0, generation]);
        let lookup = core
            .request(
                &mut scratch,
                client,
                Request::forward(any, Family::Any, b"q.example")?,
                &mut eval,
            )?
            .ok_or(Error::NotReady)?;
        let held = core.take_effect()?.ok_or(Error::NotReady)?;
        let Effect::StartQuery(query) = core.effect(held)? else {
            return Err(Error::Conflict);
        };
        let id = [query.bytes[0], query.bytes[1]];
        let admitted = core.query_admitted_native(held)?;
        let ipv4 = [record(&[1; 4], eval.utc.as_micros())?];
        assert_eq!(
            core.native_dns_result(
                &mut scratch,
                admitted,
                Packet::new(id, 0, &[], &ipv4, &[], &[]),
                &mut eval,
            )?,
            real::Disposition::AwaitingAaaa
        );
        assert_eq!(
            core.request_system(
                &mut scratch,
                client,
                Request::forward(earlier, Family::V4, b"")?,
                eval.mono,
            )?,
            None
        );

        eval.mono = core.lookup_deadline(lookup)?;
        eval.utc = AbsoluteTime::from_micros(eval.mono.0);
        assert_eq!(core.tick(&mut scratch, eval.mono)?, 1);
        assert_eq!(core.release_effect(held), Err(Error::StaleGeneration));
        assert!(!core.owns_lookup(lookup));
        assert_eq!(
            core.cache().live_bytes(),
            b"q.example".len() + b"q".len() + 4
        );

        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(core.effect(ticket)?, Effect::CancelNativeDns(admitted));
        core.release_effect(ticket)?;
        for wire in [earlier, any] {
            let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
            assert!(matches!(core.effect(ticket)?, Effect::Output(row)
                if row.wire_id == wire && row.payload == Payload::End));
            core.release_effect(ticket)?;
        }
        assert_eq!(core.take_effect()?, None);
    }
    Ok(())
}

#[test]
fn cold_search_admission_skips_scratch_and_does_not_publish_when_queue_is_full() -> Result<(), Error>
{
    let mut memory = Memory::<1024, 8192>::new([1, 2, 0, 2, 2, 1], 8, 8192)?;
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    core.set_search(&mut scratch, Some(b"office.example"))?;
    core.copy_logical_state_to(&mut scratch)?;
    core.copy_logical_state_to(&mut checkpoint)?;
    let client = core.connect()?;
    let mut work = [0; 1024];
    let mut wire = [0; 255];
    let mut p = Evaluation {
        mono: MonoInstant(19),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut |_| Ok(7),
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let first = core
        .request(
            &mut scratch,
            client,
            Request::forward(WireId([1; 4]), Family::Any, b"host")?,
            &mut p,
        )?
        .ok_or(Error::NotReady)?;
    assert!(
        scratch == checkpoint,
        "cold admission changed unused scratch"
    );

    let second = Request::forward(WireId([2; 4]), Family::V6, b"other")?;
    core.copy_logical_state_to(&mut checkpoint)?;
    assert_eq!(
        core.request(&mut scratch, client, second, &mut p),
        Err(Error::Capacity)
    );
    assert!(
        core == checkpoint,
        "full output queue consumed a reserved name, packet or generation"
    );

    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartQuery(query) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(query.lookup, first);
    assert_eq!(query.hostname, b"host.office.example");
    assert_eq!(
        &query.bytes[12..],
        b"\x04host\x06office\x07example\0\0\x01\0\x01"
    );
    core.query_unavailable(first)?;
    core.release_effect(ticket)?;

    let retried = core
        .request(&mut scratch, client, second, &mut p)?
        .ok_or(Error::NotReady)?;
    assert_ne!(retried, first);
    assert_eq!(retried.resource_id().generation, 0);
    Ok(())
}

#[test]
fn system_reply_capacity_rolls_back_names_and_preserves_the_original_start() -> Result<(), Error> {
    let mut memory = Memory::<1024, 16>::new([1, 3, 0, 1, 1, 2], 8, 16)?;
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    core.copy_logical_state_to(&mut scratch)?;
    core.copy_logical_state_to(&mut checkpoint)?;
    let client = core.connect()?;
    let mut start = |name: &[u8]| -> Result<real::LookupId, Error> {
        let id = core
            .request_system(
                &mut scratch,
                client,
                Request::forward(WireId([1; 4]), Family::V4, name)?,
                MonoInstant(1),
            )?
            .ok_or(Error::NotReady)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        core.system_admitted(id)?;
        core.release_effect(ticket)?;
        Ok(id)
    };
    let retired = start(b"retiring")?;
    let kept = start(b"keep")?;
    let address = Ipv4Addr::new(192, 0, 2, 7);
    core.system_result(&mut scratch, retired, [SystemAnswer::V4(address)])?;
    assert_eq!(
        core.cache().live_bytes(),
        4,
        "addresses need no variable byte backing"
    );
    for payload in [Payload::Raw(&address.octets()), Payload::End] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(core.effect(ticket)?, Effect::Output(row) if row.payload == payload));
        core.release_effect(ticket)?;
    }
    assert!(
        scratch == checkpoint,
        "system starts and replies should leave scratch untouched"
    );

    let wire = WireId([2; 4]);
    let lookup = core
        .request_system(
            &mut scratch,
            client,
            Request::reverse(wire, Ipv6Addr::LOCALHOST.into()),
            MonoInstant(2),
        )?
        .ok_or(Error::NotReady)?;
    let start = core.take_effect()?.ok_or(Error::NotReady)?;
    core.system_admitted(lookup)?;
    core.copy_logical_state_to(&mut checkpoint)?;
    // The first name compacts the hole left by the retired lookup and reuses
    // its blob slot. The second needs a fresh slot. Only END fails to fit.
    assert_eq!(
        core.system_result(
            &mut scratch,
            lookup,
            [SystemAnswer::Name(b"first"), SystemAnswer::Name(b"second")],
        ),
        Err(Error::Capacity)
    );
    assert!(
        core == checkpoint,
        "unpublished names must not consume original generations"
    );
    assert_eq!(core.current_effect(), Some(start));

    core.system_result(&mut scratch, lookup, [SystemAnswer::Name(b"second")])?;
    assert_eq!(core.effect(start), Err(Error::StaleGeneration));
    for payload in [Payload::Hostname(b"second"), Payload::End] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(
            matches!(core.effect(ticket)?, Effect::Output(row) if row.wire_id == wire && row.payload == payload)
        );
        core.release_effect(ticket)?;
    }
    assert!(core.owns_lookup(kept));
    assert_eq!(core.cache().live_bytes(), 4);
    assert_eq!(core.take_effect()?, None);
    Ok(())
}

#[test]
fn question_capacity_leaves_upstream_retry_pending_with_its_deadline() -> Result<(), Error> {
    let mut memory = Memory::<1024, 8192>::new([1, 2, 1, 2, 2, 8], 32, 8192)?;
    for store in [&mut memory.owner, &mut memory.stage, &mut memory.baseline] {
        store.limit_question_slots(1);
    }
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let mut work = [0; 1024];
    let mut wire = [0; 255];
    let mut eval = Evaluation {
        mono: MonoInstant(1),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut |_| Ok(1),
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let first = core
        .request(
            &mut scratch,
            client,
            Request::forward(WireId([1; 4]), Family::V4, b"first.example")?,
            &mut eval,
        )?
        .ok_or(Error::NotReady)?;
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    core.query_unavailable(first)?;
    core.release_effect(ticket)?;

    let second = core
        .request(
            &mut scratch,
            client,
            Request::forward(WireId([2; 4]), Family::V4, b"second.example")?,
            &mut eval,
        )?
        .ok_or(Error::NotReady)?;
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartQuery(original) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    let original_id = [original.bytes[0], original.bytes[1]];
    let deadline = original.deadline;
    core.replace_upstreams(&mut scratch, true)?;
    assert_eq!(core.effect(ticket), Err(Error::StaleGeneration));

    let mut resume = |core: &mut Resolver<'_>| {
        core.resume_upstream_lookup(MonoInstant(2), eval.idna, eval.random, &mut eval.text)
    };
    assert!(resume(&mut core)?);
    core.copy_logical_state_to(&mut checkpoint)?;
    assert_eq!(resume(&mut core), Err(Error::Capacity));
    assert!(
        core == checkpoint,
        "question admission failure changed live state"
    );

    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    core.query_unavailable(first)?;
    core.release_effect(ticket)?;
    assert!(resume(&mut core)?);
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    let Effect::StartQuery(retried) = core.effect(ticket)? else {
        return Err(Error::Conflict);
    };
    assert_eq!(retried.lookup, second);
    assert_eq!(retried.deadline, deadline);
    assert_eq!(retried.hostname, b"second.example");
    assert_ne!(retried.bytes[..2], original_id);
    core.disconnect(client)?;
    assert_eq!(core.effect(ticket), Err(Error::StaleGeneration));
    let replacement = core.connect()?;
    assert!(
        core.request(
            &mut scratch,
            replacement,
            Request::forward(WireId([3; 4]), Family::V4, b"new.example")?,
            &mut eval,
        )?
        .is_some(),
        "disconnect must return the leased question slot"
    );
    Ok(())
}
#[test]
fn queued_output_survives_cache_expiry_and_old_tickets_cannot_release_replacement_payload()
-> Result<(), Error> {
    let mut memory = Memory::<1024, 65535>::new([1, 4, 0, 4, 8, 8], 8, 70000)?;
    let (mut c, mut s, _before) = memory.raw_views(1)?;
    let client = c.connect()?;
    let mut stub = DnsStub::<8, 271, 1>::new()?;
    stub.add_dns_ip("127.0.0.1")?;
    let mut work = vec![0; 1024];
    let mut wire = [0; 255];
    let mut random = |_| Ok(1);
    let mut p = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::from_micros(0),
        idna: &AsciiFixture,
        random: &mut random,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let req = Request::forward(WireId([1; 4]), Family::V4, b"q")?;
    let (id, token, dns) = start(&mut c, &mut s, &mut stub, client, req, &mut p, 0)?;
    let answer = [record(&[7, 8, 9, 10], 0)?];
    c.dns_result(
        &mut s,
        id,
        token,
        Packet::new(dns, 0, &[], &answer, &[], &[]),
        &mut p,
    )?;
    cancel_head(&mut c, &mut stub)?;
    // The old Output is still queued in core while expiry frees cache's own pins.
    p.mono = MonoInstant(1);
    p.utc = AbsoluteTime::from_micros(1);
    let next = c
        .request(&mut s, client, req, &mut p)?
        .ok_or(Error::NotReady)?;
    assert_eq!(c.cache().record_count(), 0);
    assert!(c.cache().live_bytes() >= 4);
    let old_ticket = c.take_effect()?.ok_or(Error::NotReady)?;
    assert!(
        matches!(c.effect(old_ticket)?,Effect::Output(o)if o.payload==Payload::Raw(&[7,8,9,10]))
    );
    assert_eq!(c.current_effect(), Some(old_ticket));
    assert_eq!(c.take_effect()?, Some(old_ticket));
    let copied = match c.effect(old_ticket)? {
        Effect::Output(o) => {
            let mut frame = vec![0; 32];
            let n = o.encode(&mut frame)?;
            frame.truncate(n);
            frame
        }
        _ => return Err(Error::Malformed),
    };
    assert_eq!(&copied[8..], &[7, 8, 9, 10]);
    c.release_effect(old_ticket)?;
    let end = c.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(c.effect(end)?,Effect::Output(o)if o.payload==Payload::End));
    c.release_effect(end)?;
    let qt = c.take_effect()?.ok_or(Error::NotReady)?;
    let qbytes = match c.effect(qt)? {
        Effect::StartQuery(q) => {
            assert_eq!(q.lookup, next);
            q.bytes.to_vec()
        }
        _ => return Err(Error::Malformed),
    };
    assert_eq!(c.release_effect(qt), Err(Error::NotReady));
    let a = stub.resolve(&qbytes, p.mono, |_| Ok(0))?;
    let nt = a.request;
    c.query_admitted(next, a)?;
    c.release_effect(qt)?;
    let answer = [record(&[9; 4], u64::MAX)?];
    c.dns_result(
        &mut s,
        next,
        nt,
        Packet::new([qbytes[0], qbytes[1]], 0, &[], &answer, &[], &[]),
        &mut p,
    )?;
    cancel_head(&mut c, &mut stub)?;
    let newer = c.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(c.release_effect(old_ticket), Err(Error::StaleGeneration));
    assert_eq!(c.current_effect(), Some(newer));
    assert!(matches!(c.effect(newer)?,Effect::Output(o)if o.payload==Payload::Raw(&[9;4])));
    // EOF revokes the in-flight view ticket and purges its unadmitted END.
    c.disconnect(client)?;
    assert_eq!(c.release_effect(newer), Err(Error::StaleGeneration));
    assert_eq!(c.current_effect(), None);
    assert_eq!(c.effect_count(), 0);
    let replacement = c.connect()?;
    assert_ne!(replacement, client);
    assert_eq!(c.request(&mut s, replacement, req, &mut p)?, None);
    let last = c.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(c.release_effect(newer), Err(Error::StaleGeneration));
    assert!(
        matches!(c.effect(last)?,Effect::Output(o)if o.client==replacement&&o.payload==Payload::Raw(&[9;4]))
    );
    c.release_effect(last)?;
    Ok(())
}

#[test]
fn cache_reply_commits_pins_and_recency_only_when_the_full_reply_fits() -> Result<(), Error> {
    let mut memory = Memory::<255, 64>::new([1, 2, 0, 4, 8, 3], 8, 2048)?;
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    core.set_search(&mut scratch, Some(b"private"))?;
    let client = core.connect()?;
    let mut stub = DnsStub::<8, 271, 1>::new()?;
    stub.add_dns_ip("127.0.0.1")?;
    let mut work = [0; 255];
    let mut wire_name = [0; 255];
    let mut random = |_| Ok(1);
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut random,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire_name,
        },
    };
    let seeded = WireId([1; 4]);
    for (index, (name, owner, address, expires)) in [
        (
            b"q.private".as_slice(),
            b"\x01q\x07private\0".as_slice(),
            &[1; 4],
            100,
        ),
        (
            b"r.example".as_slice(),
            b"\x01r\x07example\0".as_slice(),
            &[2; 4],
            1,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let request = Request::forward(seeded, Family::V4, name)?;
        let (lookup, token, dns) = start(
            &mut core,
            &mut scratch,
            &mut stub,
            client,
            request,
            &mut eval,
            0,
        )?;
        let rows = [Record {
            name: Name::from_wire(owner)?,
            ..record(address, expires)?
        }];
        core.dns_result(
            &mut scratch,
            lookup,
            token,
            Packet::new(dns, 0, &[], &rows, &[], &[]),
            &mut eval,
        )?;
        cancel_head(&mut core, &mut stub)?;
        if index == 0 {
            while let Some(ticket) = core.take_effect()? {
                core.release_effect(ticket)?;
            }
        }
    }

    let wire_id = WireId([2; 4]);
    let search = Request::forward(wire_id, Family::V4, b"q")?;
    core.copy_logical_state_to(&mut checkpoint)?;
    core.copy_logical_state_to(&mut scratch)?;
    assert_eq!(core.effect_count(), 2);
    assert_eq!(
        core.request(&mut scratch, client, search, &mut eval),
        Err(Error::Capacity)
    );
    assert!(
        core == checkpoint,
        "the failed END must roll back row pins and recency"
    );
    assert!(scratch == checkpoint);

    for payload in [Payload::Raw(&[2; 4]), Payload::End] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(
            core.effect(ticket)?,
            Effect::Output(real::Output {
                client,
                wire_id: seeded,
                payload,
            })
        );
        core.release_effect(ticket)?;
    }
    assert_eq!(core.request(&mut scratch, client, search, &mut eval)?, None);
    assert!(
        scratch == checkpoint,
        "a complete search-suffix hit must not copy state"
    );
    for payload in [Payload::Raw(&[1; 4]), Payload::End] {
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(
            core.effect(ticket)?,
            Effect::Output(real::Output {
                client,
                wire_id,
                payload,
            })
        );
        core.release_effect(ticket)?;
    }

    // The successful response promoted q.private. The now-expired bucket
    // behind it must stay untouched by an exact hit at the front.
    eval.utc = AbsoluteTime::from_micros(2);
    let exact = Request::forward(wire_id, Family::V4, b"q.private")?;
    assert_eq!(core.request(&mut scratch, client, exact, &mut eval)?, None);
    assert_eq!(core.cache().record_count(), 2);
    assert!(scratch == checkpoint);
    Ok(())
}

#[test]
fn wrong_family_misses_promote_original_then_suffix_only_after_admission() -> Result<(), Error> {
    let mut memory = Memory::<255, 64>::new([1, 2, 0, 4, 8, 2], 8, 2048)?;
    let (mut core, mut scratch, mut checkpoint) = memory.raw_views(1)?;
    let client = core.connect()?;
    let mut stub = DnsStub::<8, 271, 1>::new()?;
    stub.add_dns_ip("127.0.0.1")?;
    let mut work = [0; 255];
    let mut wire_name = [0; 255];
    let mut random = |_| Ok(1);
    let mut eval = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::UNIX_EPOCH,
        idna: &AsciiFixture,
        random: &mut random,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire_name,
        },
    };
    let wire = WireId([1; 4]);
    for (name, owner, expires) in [
        (b"q.private".as_slice(), b"\x01q\x07private\0".as_slice(), 1),
        (b"q".as_slice(), b"\x01q\0".as_slice(), 100),
        (b"r.example".as_slice(), b"\x01r\x07example\0".as_slice(), 1),
    ] {
        let request = Request::forward(wire, Family::V4, name)?;
        let (lookup, token, dns) = start(
            &mut core,
            &mut scratch,
            &mut stub,
            client,
            request,
            &mut eval,
            0,
        )?;
        let rows = [Record {
            name: Name::from_wire(owner)?,
            ..record(&[1; 4], expires)?
        }];
        core.dns_result(
            &mut scratch,
            lookup,
            token,
            Packet::new(dns, 0, &[], &rows, &[], &[]),
            &mut eval,
        )?;
        cancel_head(&mut core, &mut stub)?;
        if name != b"r.example" {
            while let Some(ticket) = core.take_effect()? {
                core.release_effect(ticket)?;
            }
        }
    }
    core.set_search(&mut scratch, Some(b"private"))?;
    core.copy_logical_state_to(&mut checkpoint)?;
    core.copy_logical_state_to(&mut scratch)?;
    let search = Request::forward(wire, Family::V6, b"q")?;
    assert_eq!(core.effect_count(), 2);
    assert_eq!(
        core.request(&mut scratch, client, search, &mut eval),
        Err(Error::Capacity)
    );
    assert!(
        core == checkpoint,
        "refused admission changed the cache or original effects"
    );
    assert!(scratch == checkpoint);
    while let Some(ticket) = core.take_effect()? {
        core.release_effect(ticket)?;
    }

    let lookup = core
        .request(&mut scratch, client, search, &mut eval)?
        .ok_or(Error::NotReady)?;
    assert!(
        scratch == checkpoint,
        "live misses must not copy the resolver state"
    );
    let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(core.effect(ticket)?, Effect::StartQuery(q) if q.lookup == lookup));
    core.query_unavailable(lookup)?;
    core.release_effect(ticket)?;

    // After promotions the order is q.private, q, r.example. An exact q
    // hit expires only the first bucket; a missing or reversed promotion
    // either leaves both expired buckets or removes both.
    eval.utc = AbsoluteTime::from_micros(2);
    let exact = Request::forward(wire, Family::V4, b"q")?;
    assert_eq!(core.request(&mut scratch, client, exact, &mut eval)?, None);
    assert_eq!(core.cache().record_count(), 2);
    Ok(())
}

#[test]
fn wrong_pair_staging_is_rejected_before_either_owner_or_scratch_is_copied() -> Result<(), Error> {
    let mut one = Memory::<1024, 65535>::new([1, 2, 0, 2, 4, 4], 8, 70000)?;
    let mut two = Memory::<1024, 65535>::new([1, 2, 0, 2, 4, 4], 8, 70000)?;
    let (mut c, mut s, mut before) = one.raw_views(1)?;
    let (other, mut foreign, mut other_before) = two.raw_views(1)?;
    let client = c.connect()?;
    c.copy_logical_state_to(&mut before)?;
    other.copy_logical_state_to(&mut foreign)?;
    other.copy_logical_state_to(&mut other_before)?;
    let mut work = [0; 1024];
    let mut wire = [0; 255];
    let mut rng = |_| Ok(1);
    let mut p = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::from_micros(0),
        idna: &AsciiFixture,
        random: &mut rng,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    assert_eq!(
        c.request(
            &mut foreign,
            client,
            Request::forward(WireId([1; 4]), Family::V4, b"q")?,
            &mut p
        ),
        Err(Error::InvalidInput)
    );
    assert!(c == before);
    assert!(other == other_before);
    assert_eq!(
        other.copy_logical_state_to(&mut s),
        Err(Error::InvalidInput)
    );
    assert!(c == before);
    c.shutdown();
    assert_eq!(c.tick(&mut s, p.mono), Err(Error::Closed));
    assert_eq!(c.tick(&mut foreign, p.mono), Err(Error::InvalidInput));
    assert!(foreign == other_before);
    Ok(())
}
#[test]
fn resetting_same_buffers_requires_new_epoch_and_old_ticket_cannot_release_new_effect()
-> Result<(), Error> {
    let mut memory = Memory::<1024, 65535>::new([1, 2, 2, 2, 4, 4], 8, 70000)?;
    let old;
    {
        let (mut c, mut s, _b) = memory.raw_views(1)?;
        let client = c.connect()?;
        c.load_machine_files(&mut s, b"127.0.0.1 q\n", b"")?;
        let mut work = [0; 1024];
        let mut wire = [0; 255];
        let mut rng = |_| Err(Error::Entropy);
        let mut p = Evaluation {
            mono: MonoInstant(0),
            utc: AbsoluteTime::from_micros(0),
            idna: &AsciiFixture,
            random: &mut rng,
            text: TextScratch {
                work: &mut work,
                wire_name: &mut wire,
            },
        };
        c.request(
            &mut s,
            client,
            Request::forward(WireId([1; 4]), Family::V4, b"q")?,
            &mut p,
        )?;
        old = c.take_effect()?.ok_or(Error::NotReady)?;
    }
    let (mut c, mut s, _b) = memory.raw_views(2)?;
    let client = c.connect()?;
    c.load_machine_files(&mut s, b"127.0.0.2 q\n", b"")?;
    let mut work = [0; 1024];
    let mut wire = [0; 255];
    let mut rng = |_| Err(Error::Entropy);
    let mut p = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::from_micros(0),
        idna: &AsciiFixture,
        random: &mut rng,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    c.request(
        &mut s,
        client,
        Request::forward(WireId([2; 4]), Family::V4, b"q")?,
        &mut p,
    )?;
    let new = c.take_effect()?.ok_or(Error::NotReady)?;
    assert_ne!(new, old);
    assert_eq!(c.release_effect(old), Err(Error::StaleGeneration));
    assert!(matches!(c.effect(new)?,Effect::Output(o)if o.payload==Payload::Raw(&[127,0,0,2])));
    c.release_effect(new)?;
    Ok(())
}
#[test]
fn complete_65500_byte_record_is_copied_into_modest_aggregate_pool_without_per_record_width_product()
-> Result<(), Error> {
    let mut memory = Memory::<1024, 65535>::new([1, 2, 0, 2, 4096, 4], 8, 70000)?;
    let (mut c, mut s, _b) = memory.raw_views(1)?;
    let client = c.connect()?;
    let mut stub = DnsStub::<8, 271, 1>::new()?;
    stub.add_dns_ip("127.0.0.1")?;
    let mut work = vec![0; 1024];
    let mut wire = [0; 255];
    let mut rng = |_| Ok(1);
    let mut p = Evaluation {
        mono: MonoInstant(0),
        utc: AbsoluteTime::from_micros(0),
        idna: &AsciiFixture,
        random: &mut rng,
        text: TextScratch {
            work: &mut work,
            wire_name: &mut wire,
        },
    };
    let (id, token, dns) = start(
        &mut c,
        &mut s,
        &mut stub,
        client,
        Request::forward(WireId([1; 4]), Family::V4, b"q")?,
        &mut p,
        0,
    )?;
    let mut bytes = vec![0xa5; 65500];
    let mut wire_packet = vec![0; 65535];
    let rr = Record {
        name: Name::from_wire(b"\x01q\0")?,
        kind: Type(65000),
        class: 3,
        expiration: AbsoluteTime::from_micros(60_000_000),
        data: RData::Raw(&bytes),
    };
    let records = [rr];
    let n = Packet::new(dns, 0x8180, &[], &records, &[], &[]).encode(p.utc, &mut wire_packet)?;
    assert!(n <= 65535);
    wire_packet.truncate(n);
    let mut arena_bytes = vec![0; 70000];
    {
        let mut arena = gnunet_dns::Arena::new(&mut arena_bytes);
        let mut queries = [];
        let mut records = [Record::EMPTY; 1];
        let parsed = Packet::parse(
            &wire_packet,
            p.utc,
            &mut arena,
            &mut queries,
            &mut records,
            gnunet_dns::Limits::DNS,
        )?;
        wire_packet.fill(0);
        c.dns_result(&mut s, id, token, parsed, &mut p)?;
    }
    bytes.fill(0);
    arena_bytes.fill(0);
    assert_eq!(c.cache().record_count(), 1);
    assert!(c.cache().live_bytes() >= 65500);
    assert!(c.cache().live_bytes() < 70000);
    assert_eq!(c.byte_capacity(), 70000);
    cancel_head(&mut c, &mut stub)?;
    let end = c.take_effect()?.ok_or(Error::NotReady)?;
    assert!(matches!(c.effect(end)?,Effect::Output(o)if o.payload==Payload::End));
    c.release_effect(end)?;
    Ok(())
}
#[test]
fn safe_fullwidth_host_profile_construction_uses_vectors_and_small_control_structs()
-> Result<(), Error> {
    let geometry = [64, 128, 1024, 1025, 4096, 512];
    let mut owner = Store::new(geometry, 8 * 1024 * 1024)?;
    let mut staging = Store::new(geometry, 8 * 1024 * 1024)?;
    let allocated = owner.allocated_bytes() + staging.allocated_bytes();
    assert!(allocated < 24 * 1024 * 1024);
    let limits = Limits {
        max_name_bytes: 65535,
        max_record_bytes: 65535,
        cname_hops: 32,
    };
    let mut core = Resolver::new(owner.buffers(), limits, 1)?;
    let _scratch = core.make_scratch(staging.buffers())?;
    assert!(Resolver::control_bytes() < 4096);
    assert_eq!(core.byte_capacity(), 8 * 1024 * 1024);
    core.connect()?;
    core.shutdown();
    let t = core.take_effect()?.ok_or(Error::NotReady)?;
    assert_eq!(core.effect(t)?, Effect::Stop);
    core.release_effect(t)?;
    assert_eq!(core.take_effect()?, None);
    Ok(())
}

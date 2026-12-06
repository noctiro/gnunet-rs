//! Source-derived pure transition tests. Native acknowledgments are injected inputs,
//! not claims that these tests execute a native child or daemon.
mod support;

use support::{Require, TestResult, next_spawn, next_term};

use gnunet_arm_core::wire::{self, ArmAbi, ResultCode, ServiceStatus, WireId};
use gnunet_arm_service_core::*;

static SPECS: [ServiceSpec<'static>; 2] = [
    ServiceSpec {
        name: b"finished",
        binary: b"configured-service-name",
        command: b"prepared-real-recipe",
        immediate: false,
        pipe_control: false,
    },
    ServiceSpec {
        name: b"empty-prefix",
        binary: b"owned-binary",
        command: b"",
        immediate: false,
        pipe_control: false,
    },
];
fn fixture(
    frame_count: usize,
    capacity: usize,
    test: impl FnOnce(&mut Owner<'_, '_, '_, '_>) -> TestResult,
) -> TestResult {
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = core::array::from_fn::<_, 4, _>(|_| ClientSlot::new());
    let mut buffers = (0..frame_count)
        .map(|_| vec![0xA5; capacity])
        .collect::<Vec<_>>();
    let mut frames = buffers
        .iter_mut()
        .map(|b| FrameSlot::new(b))
        .collect::<Vec<_>>();
    let mut listeners = [];
    let mut scope = OwnerScope::new();
    let mut owner = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("valid registry")?;
    assert_eq!(owner.startup_next(), Ok(false));
    test(&mut owner)
}
fn frames<'scope>(
    owner: &mut Owner<'scope, '_, '_, '_>,
) -> TestResult<Vec<(ClientId<'scope>, Vec<u8>)>> {
    let mut output = Vec::new();
    while let Some(f) = owner.frame() {
        let ticket = f.ticket;
        output.push((f.client, f.bytes.to_vec()));
        owner.release_frame(ticket).require("owned frame")?;
    }
    Ok(output)
}
fn spawn<'scope>(
    owner: &mut Owner<'scope, '_, '_, '_>,
    client: ClientId,
    id: u64,
    name: &[u8],
    utc: u64,
) -> TestResult<ChildId<'scope>> {
    owner
        .start(client, WireId(id), name)
        .require("start admission")?;
    assert!(
        owner.frame().is_none(),
        "effect alone is not a successful result"
    );
    let (ticket, child, _) = next_spawn(owner)?;
    assert!(
        owner.take_native().require("epoch")?.is_none(),
        "lease exactly once"
    );
    assert_eq!(
        owner
            .spawned(ticket, SpawnOutcome::Admitted, utc)
            .require("actual host outcome")?
            .resource_closures,
        0
    );
    Ok(child)
}
fn empty_rows() -> [wire::ServiceInfo<'static>; 2] {
    [wire::ServiceInfo {
        name: b"",
        binary: b"",
        status: ServiceStatus::STOPPED,
        last_exit_status: 0,
        restart_at: 0,
        last_started_at: 0,
    }; 2]
}
#[test]
fn wire_baseline_unknown_extension_reserved_list_and_snapshot() -> TestResult {
    fixture(8, 512, |o| {
        let c = o.connect().require("client")?;
        let mut rows = empty_rows();
        o.receive(c, &[0, 4, 0xFD, 0xE8], 0, &mut rows)
            .require("unknown extension ignored")?;
        o.receive(c, &[0, 4, 0, 15], 0, &mut rows).require("TEST")?;
        let mut request = [0; 16];
        wire::Request::List {
            reserved: 123,
            id: WireId(0xFEDC_BA98_7654_3210),
        }
        .encode(&mut request)
        .require("list")?;
        o.receive(c, &request, 0, &mut rows)
            .require("nonzero reserved accepted")?;
        let out = frames(o)?;
        assert_eq!(out[0].1, [0, 4, 0, 15]);
        let list = wire::List::decode(ArmAbi::U64Align8, &out[1].1).require("official list")?;
        assert_eq!(list.id().require("id")?, WireId(0xFEDC_BA98_7654_3210));
        assert_eq!(
            list.get(0).require("row")?.require("present")?.restart_at,
            u64::MAX
        );
        assert_eq!(
            list.get(1).require("row")?.require("present")?.name,
            b"empty-prefix"
        );
        assert_eq!(
            o.receive(c, &[0, 5, 0, 15, 0], 0, &mut rows),
            Err(Error::Malformed)
        );
        Ok(())
    })
}
#[test]
fn native_failure_and_admission_are_distinct_from_unexecuted_effect() -> TestResult {
    fixture(4, 128, |o| {
        let c = o.connect().require("client")?;
        o.start(c, WireId(7), b"EMPTY-PREFIX").require("request")?;
        let (ticket, _, _) = next_spawn(o)?;
        assert!(o.frame().is_none());
        let report = o
            .spawned(ticket, SpawnOutcome::Failed, 99)
            .require("actual failed host attempt")?;
        assert_eq!(report.resource_closures, 0);
        let out = frames(o)?;
        assert_eq!(
            wire::ResultReply::decode(ArmAbi::U64Align8, &out[0].1)
                .require("result")?
                .result,
            ResultCode::START_FAILED
        );
        let info = o.info(o.service(1).require("service")?).require("info")?;
        assert_eq!(info.last_started, 0);
        assert!(info.force_start);
        assert_eq!(
            o.restart(999),
            Ok(None),
            "spawn failure does not create automatic retry"
        );
        Ok(())
    })
}
#[test]
fn monitor_duplicates_deduplicate_and_queue1024_is_still_allowed() -> TestResult {
    fixture(8, 128, |o| {
        let c = o.connect().require("client")?;
        o.monitor(c).require("monitor")?;
        o.monitor(c).require("repeat")?;
        assert_eq!(frames(o)?.len(), 2, "direct ack each time");
        o.set_mq_length(c, 1024).require("queue")?;
        let child = spawn(o, c, 1, b"FiNiShEd", 123)?;
        let out = frames(o)?;
        assert_eq!(out.len(), 2);
        assert_eq!(
            wire::Status::decode(&out[0].1).require("status")?.status,
            wire::MonitorStatus::STARTING
        );
        o.set_mq_length(c, 1025).require("queue")?;
        assert_eq!(
            o.reaped(child, Exit::Exited(0), 124)
                .require("actual reap")?
                .resource_closures,
            0
        );
        assert!(frames(o)?.is_empty(), "skip >1024 optional broadcast");
        assert_eq!(
            o.info(o.service(0).require("service")?)
                .require("info")?
                .status,
            ServiceStatus::FINISHED
        );
        Ok(())
    })
}
#[test]
fn old_native_attempt_cannot_ack_new_stop_of_same_child() -> TestResult {
    fixture(8, 128, |o| {
        let c = o.connect().require("client")?;
        let child = spawn(o, c, 1, b"finished", 10)?;
        frames(o)?;
        o.stop(c, WireId(2), b"finished", 20).require("stop")?;
        let (first, _) = next_term(o)?;
        o.term_attempted(first)
            .require("actual kill attempt, success/failure irrelevant")?;
        o.disconnect(c).require("EOF")?;
        let c2 = o.connect().require("reused slot")?;
        assert_ne!(c, c2);
        assert_eq!(
            o.info(o.service(0).require("service")?)
                .require("info")?
                .status,
            ServiceStatus::STARTED,
            "EOF clears stopping marker"
        );
        o.stop(c2, WireId(3), b"finished", 30).require("retarget")?;
        let (second, got) = next_term(o)?;
        assert_eq!(got, child);
        assert_ne!(first, second);
        assert_eq!(o.term_attempted(first), Err(Error::Stale));
        o.term_attempted(second).require("actual second attempt")?;
        assert_eq!(
            o.reaped(child, Exit::Signaled(15), 31)
                .require("real wait")?
                .resource_closures,
            0
        );
        let out = frames(o)?;
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, c2);
        let result = wire::ResultReply::decode(ArmAbi::U64Align8, &out[0].1).require("result")?;
        assert_eq!(result.id, WireId(3));
        assert_eq!(result.result, ResultCode::STOPPED);
        assert_eq!(o.reaped(child, Exit::Signaled(15), 32), Err(Error::Stale));
        Ok(())
    })
}
#[test]
fn clean_exit_never_schedules_forced_restart_by_itself() -> TestResult {
    fixture(4, 128, |o| {
        let c = o.connect().require("client")?;
        let child = spawn(o, c, 1, b"finished", 100)?;
        frames(o)?;
        assert_eq!(
            o.reaped(child, Exit::Exited(0), 101)
                .require("reap")?
                .resource_closures,
            0
        );
        assert_eq!(o.restart(102), Ok(None));
        assert!(
            o.take_listener()
                .require("no actual bound listeners")?
                .is_none()
        );
        assert!(o.take_native().require("epoch")?.is_none());
        Ok(())
    })
}
#[test]
fn exact_source_backoff_origin_and_failed_scan_do_not_spin() -> TestResult {
    fixture(8, 128, |o| {
        let c = o.connect().require("client")?;
        let child = spawn(o, c, 1, b"finished", 100_000)?;
        frames(o)?;
        assert_eq!(
            o.reaped(child, Exit::Exited(7), 100_001)
                .require("reap")?
                .resource_closures,
            0
        );
        let info = o.info(o.service(0).require("service")?).require("info")?;
        assert_eq!(info.restart_at, 101_001);
        assert_eq!(info.backoff, 2000);
        let immediate = o
            .take_timer()
            .require("immediate source epoch")?
            .require("IDLE callback request")?;
        assert_eq!(immediate.action, TimerAction::Arm { at_utc: 100_001 });
        o.timer_applied(immediate.ticket)
            .require("actual immediate task registered")?;
        o.timer_fired(immediate.id)
            .require("actual immediate task fired")?;
        assert_eq!(o.restart(100_001), Ok(Some(101_001)));
        assert!(o.take_native().require("epoch")?.is_none());
        let timer = o
            .take_timer()
            .require("timer epoch")?
            .require("real scheduler arm requested")?;
        o.timer_applied(timer.ticket)
            .require("actual scheduler registration")?;
        o.timer_fired(timer.id)
            .require("actual source task fired")?;
        assert_eq!(o.restart(101_001), Ok(Some(101_001)));
        let (ticket, _, _) = next_spawn(o)?;
        assert_eq!(
            o.spawned(ticket, SpawnOutcome::Failed, 101_001)
                .require("native failure")?
                .resource_closures,
            0
        );
        assert_eq!(
            o.restart(101_001),
            Ok(None),
            "scan resumes after failed entry, does not retry it forever"
        );
        let child = spawn(o, c, 2, b"finished", 999_999)?;
        frames(o)?;
        assert_eq!(
            o.reaped(child, Exit::Exited(9), 101_001 + 32 * 60_000_000)
                .require("reap")?
                .resource_closures,
            0
        );
        let info = o.info(o.service(0).require("service")?).require("info")?;
        assert_eq!(info.restart_at, 101_001 + 32 * 60_000_000);
        assert_eq!(info.backoff, 2000);
        Ok(())
    })
}
#[test]
fn capacity_rejection_has_no_partial_start_or_native_authority() -> TestResult {
    fixture(0, 128, |o| {
        let c = o.connect().require("client")?;
        let id = o.service(0).require("service")?;
        let before = o.info(id).require("info")?;
        assert_eq!(o.start(c, WireId(1), b"finished"), Err(Error::Capacity));
        assert_eq!(o.info(id).require("unchanged")?, before);
        assert!(o.take_native().require("epoch")?.is_none());
        Ok(())
    })
}
#[test]
fn per_client_output_order_pinned_lease_and_stale_ticket() -> TestResult {
    fixture(8, 128, |o| {
        let c = o.connect().require("client")?;
        let other = o.connect().require("other")?;
        o.test(c).require("test1")?;
        o.test(c).require("test2")?;
        o.test(other).require("other test")?;
        let first = o.frame().require("first")?;
        let old = first.ticket;
        assert_eq!(first.client, c);
        let parallel = o.frame().require("separate MQ may progress")?;
        assert_eq!(parallel.client, other);
        let separate = parallel.ticket;
        assert!(o.frame().is_none(), "same MQ later frame waits prior lease");
        o.release_frame(separate).require("separate")?;
        o.disconnect(c).require("EOF revokes old frames")?;
        let new = o.connect().require("reuse")?;
        assert_ne!(new, c);
        o.test(new).require("new frame")?;
        assert_eq!(o.release_frame(old), Err(Error::Stale));
        assert_eq!(frames(o)?.len(), 1);
        Ok(())
    })
}

#[cfg(feature = "alloc")]
#[test]
fn owned_list_handoff_moves_the_original_buffer() -> TestResult {
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut frames = [FrameSlot::owned(16), FrameSlot::owned(512)];
    let mut owner = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut [],
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("configured owner")?;
    assert_eq!(owner.startup_next(), Ok(false));
    let client = owner.connect().require("client")?;
    owner
        .list(client, WireId(1), &mut empty_rows())
        .require("queued LIST")?;
    owner.test(client).require("smaller free slot")?;
    let list = owner.frame().require("early LIST")?;
    let pointer = list.bytes.as_ptr();
    let ticket = list.ticket;
    assert!(owner.frame().is_none());
    let bytes = owner.take_frame(ticket).require("original owned LIST")?;
    assert_eq!(bytes.as_ptr(), pointer);
    assert_eq!(bytes.len(), owner.maximum_list_bytes());
    assert_eq!(
        wire::List::decode(ArmAbi::U64Align8, &bytes)
            .require("official LIST")?
            .id(),
        Ok(WireId(1))
    );
    assert_eq!(owner.take_frame(ticket), Err(Error::Stale));
    let test = owner.frame().require("queued TEST")?.ticket;
    assert_eq!(owner.take_frame(test), Ok(vec![0, 4, 0, 15]));
    Ok(())
}
#[test]
fn shutdown_during_pending_spawn_really_requests_term_after_actual_admission() -> TestResult {
    fixture(4, 128, |o| {
        let c = o.connect().require("client")?;
        o.start(c, WireId(1), b"finished").require("start")?;
        let (ticket, child, _) = next_spawn(o)?;
        o.begin_shutdown(50);
        assert!(!o.children_drained());
        assert!(o.take_listener().require("no actual listeners")?.is_none());
        assert_eq!(
            o.spawned(ticket, SpawnOutcome::Admitted, 51)
                .require("actual fork admitted")?
                .resource_closures,
            0
        );
        let (ticket, got) = next_term(o)?;
        assert_eq!(got, child);
        o.begin_shutdown(52);
        assert!(
            o.take_native().require("epoch")?.is_none(),
            "idempotent shutdown cannot duplicate leased signal"
        );
        o.term_attempted(ticket).require("actual signal attempt")?;
        assert!(!o.children_drained());
        assert_eq!(
            o.reaped(child, Exit::Exited(0), 53)
                .require("real wait")?
                .resource_closures,
            0
        );
        assert!(o.children_drained());
        Ok(())
    })
}
#[test]
fn source_self_stop_is_queued_then_generic_trigger_and_does_not_forge_eof() -> TestResult {
    fixture(4, 128, |o| {
        let c = o.connect().require("client")?;
        o.monitor(c).require("monitor")?;
        frames(o)?;
        o.stop_arm(c, WireId(91), b"ARM").require("stop arm")?;
        assert_eq!(o.client_persisted(c), Ok(true));
        assert!(o.take_shutdown_request());
        assert!(!o.take_shutdown_request());
        let out = frames(o)?;
        assert_eq!(
            wire::Status::decode(&out[0].1).require("status")?.service,
            b"ARM"
        );
        assert_eq!(
            wire::ResultReply::decode(ArmAbi::U64Align8, &out[1].1)
                .require("result")?
                .result,
            ResultCode::STOPPING
        );
        assert!(!o.children_drained(), "no fabricated generic shutdown");
        o.begin_shutdown(100);
        assert!(o.children_drained());
        Ok(())
    })
}
#[test]
fn real_reap_is_not_lost_to_optional_resource_pressure() -> TestResult {
    fixture(2, 128, |o| {
        let c = o.connect().require("client")?;
        o.monitor(c).require("monitor")?;
        frames(o)?;
        let child = spawn(o, c, 1, b"finished", 10)?; // both slots contain admitted STARTING/status
        o.begin_shutdown(20);
        let report = o
            .reaped(child, Exit::Exited(0), 21)
            .require("actual wait cannot fabricate live child")?;
        assert_eq!(report.resource_closures, 1);
        assert_eq!(o.resource_closures().collect::<Vec<_>>(), vec![c]);
        assert!(o.children_drained());
        o.disconnect(c)
            .require("actual host close acknowledgment")?;
        assert!(o.resource_closures().next().is_none());
        assert!(frames(o)?.is_empty());
        Ok(())
    })
}

#[test]
fn list_envelope_is_actual_snapshot_while_service_state_changes() -> TestResult {
    fixture(8, 512, |o| {
        let c = o.connect().require("client")?;
        let mut scratch = empty_rows();
        o.list(c, WireId(70), &mut scratch)
            .require("snapshot queued")?;
        o.start(c, WireId(71), b"finished").require("start")?;
        let (ticket, _, _) = next_spawn(o)?;
        assert!(o.native_current(ticket));
        assert_eq!(
            o.spawned(ticket, SpawnOutcome::Admitted, 99)
                .require("actual admission")?
                .resource_closures,
            0
        );
        assert!(!o.native_current(ticket));
        let out = frames(o)?;
        let prior = wire::List::decode(ArmAbi::U64Align8, &out[0].1).require("prior LIST bytes")?;
        assert_eq!(
            prior.get(0).require("row")?.require("present")?.status,
            ServiceStatus::STOPPED
        );
        assert_eq!(
            o.info(o.service(0).require("service")?)
                .require("actual current state")?
                .status,
            ServiceStatus::STARTED
        );
        Ok(())
    })
}
#[test]
fn self_stop_required_reservation_cannot_overwrite_another_clients_reused_slot() -> TestResult {
    fixture(2, 128, |o| {
        let other = o.connect().require("other client")?;
        o.monitor(other).require("first subscriber")?;
        frames(o)?;
        let caller = o.connect().require("self-stop caller")?;
        o.monitor(caller).require("last subscriber visited first")?;
        frames(o)?;
        o.test(other).require("one occupied slot")?;
        o.stop_arm(caller, WireId(999), b"arm")
            .require("request admitted, caller resource closure explicit")?;
        assert_eq!(o.resource_closures().collect::<Vec<_>>(), vec![caller]);
        let output = frames(o)?;
        assert_eq!(output.len(), 2);
        assert!(output.iter().all(|(target, _)| *target == other));
        assert_eq!(output[0].1, [0, 4, 0, 15]);
        let status = wire::Status::decode(&output[1].1)
            .require("must remain the other recipient's STATUS, never caller's RESULT")?;
        assert_eq!(status.status, wire::MonitorStatus::STOPPING);
        assert_eq!(status.service, b"arm");
        assert!(o.take_shutdown_request());
        Ok(())
    })
}

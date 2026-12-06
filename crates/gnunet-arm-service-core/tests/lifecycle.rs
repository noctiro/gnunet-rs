//! Source-order pure control tests. Applied/reaped inputs are injected host reports,
//! never statements that these tests execute OS sockets or processes.
mod support;

use support::{Require, TestResult, next_spawn, next_term};

use gnunet_arm_core::wire::{ArmAbi, ServiceStatus, WireId};
use gnunet_arm_service_core::*;
static SPECS: [ServiceSpec<'static>; 2] = [
    ServiceSpec {
        name: b"first",
        binary: b"a",
        command: b"recipe-a",
        immediate: false,
        pipe_control: false,
    },
    ServiceSpec {
        name: b"second",
        binary: b"b",
        command: b"recipe-b",
        immediate: false,
        pipe_control: false,
    },
];
#[test]
fn every_parent_listener_close_is_acknowledged_before_any_child_term() -> TestResult {
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut listeners = [ListenerSlot::new(), ListenerSlot::new()];
    let mut a = [0; 128];
    let mut b = [0; 128];
    let mut c = [0; 128];
    let mut d = [0; 128];
    let mut frames = [
        FrameSlot::new(&mut a),
        FrameSlot::new(&mut b),
        FrameSlot::new(&mut c),
        FrameSlot::new(&mut d),
    ];
    let mut o = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("owner")?;
    let first = o.service(0).require("first")?;
    let second = o.service(1).require("second")?;
    o.register_listener(first)
        .require("actual host-bound first")?;
    o.register_listener(second)
        .require("actual host-bound second")?;
    assert_eq!(o.connect(), Err(Error::Busy));
    assert_eq!(o.startup_next(), Ok(false));
    for _ in 0..2 {
        let effect = o
            .take_listener()
            .require("listener epoch")?
            .require("arm")?;
        assert_eq!(effect.action, ListenerAction::Arm);
        o.listener_applied(effect.ticket).require("actual arm")?;
    }
    let client = o.connect().require("serving client")?;
    o.start(client, WireId(1), b"first")
        .require("request first")?;
    assert!(o.take_native().require("native")?.is_none());
    let disarm = o.take_listener().require("epoch")?.require("disarm")?;
    assert_eq!(disarm.action, ListenerAction::Disarm);
    o.listener_applied(disarm.ticket).require("actual disarm")?;
    let (ticket, child1, id) = next_spawn(&mut o)?;
    assert_eq!(id, first);
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Admitted, 1)
            .require("actual admitted")?
            .resource_closures,
        0
    );
    o.start(client, WireId(2), b"second").require("second")?;
    let disarm = o
        .take_listener()
        .require("epoch")?
        .require("disarm second")?;
    o.listener_applied(disarm.ticket)
        .require("actual second disarm")?;
    let (ticket, child2, id) = next_spawn(&mut o)?;
    assert_eq!(id, second);
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Admitted, 2)
            .require("actual second admitted")?
            .resource_closures,
        0
    );
    o.begin_shutdown(3);
    assert_eq!(o.phase(), Phase::Draining);
    assert!(!o.listeners_closed());
    assert!(o.take_native().require("cleanup")?.is_none());
    let close1 = o
        .take_listener()
        .require("close has no ordinary epoch")?
        .require("first close")?;
    assert_eq!(close1.action, ListenerAction::Close);
    assert!(
        o.take_native()
            .require("intent is not completion")?
            .is_none()
    );
    o.listener_applied(close1.ticket)
        .require("actual first close")?;
    assert!(
        o.take_native()
            .require("second parent still open")?
            .is_none()
    );
    let close2 = o
        .take_listener()
        .require("close")?
        .require("second close")?;
    assert_eq!(close2.action, ListenerAction::Close);
    assert!(
        o.take_native()
            .require("leased second close still incomplete")?
            .is_none()
    );
    o.listener_applied(close2.ticket)
        .require("actual second close")?;
    assert!(o.listeners_closed());
    for expected in [child1, child2] {
        let (ticket, child) = next_term(&mut o)?;
        assert_eq!(child, expected);
        o.term_attempted(ticket).require("actual TERM attempt")?;
    }
    assert!(!o.children_drained());
    assert_eq!(
        o.reaped(child1, Exit::Exited(0), 4)
            .require("actual first wait")?
            .resource_closures,
        0
    );
    assert_eq!(
        o.reaped(child2, Exit::Exited(0), 5)
            .require("actual second wait")?
            .resource_closures,
        0
    );
    assert!(o.children_drained());
    Ok(())
}
#[test]
fn leased_arm_is_not_lost_when_spawn_changes_desired_readiness() -> TestResult {
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut listeners = [ListenerSlot::new()];
    let mut data = [0; 128];
    let mut frames = [FrameSlot::new(&mut data)];
    let mut o = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("owner")?;
    let id = o
        .register_listener(o.service(0).require("service")?)
        .require("actual bound listener")?;
    let arm = o.take_listener().require("epoch")?.require("arm")?;
    assert_eq!(o.startup_next(), Ok(false));
    let c = o.connect().require("client")?;
    o.start(c, WireId(1), b"first")
        .require("start while old arm lease retained")?;
    assert!(o.listener_current(arm.ticket));
    assert!(
        o.take_native()
            .require("not yet safely disarmed")?
            .is_none()
    );
    o.listener_applied(arm.ticket)
        .require("actual arm completion retained across cancellation")?;
    assert_eq!(o.listener_applied(arm.ticket), Err(Error::Stale));
    let disarm = o
        .take_listener()
        .require("epoch")?
        .require("source disarm before fork")?;
    assert_eq!(disarm.listener, id);
    assert_eq!(disarm.action, ListenerAction::Disarm);
    assert!(
        o.take_native()
            .require("intent not actual cancellation")?
            .is_none()
    );
    o.listener_applied(disarm.ticket).require("actual disarm")?;
    let (ticket, _, _) = next_spawn(&mut o)?;
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Failed, 1)
            .require("real preparation/fork failure")?
            .resource_closures,
        0
    );
    assert!(
        o.take_listener()
            .require("failure does not silently rearm")?
            .is_none()
    );
    Ok(())
}
#[test]
fn old_readiness_registration_cannot_launch_after_a_new_arm() -> TestResult {
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [];
    let mut listeners = [ListenerSlot::new()];
    let mut frames = [];
    let mut o = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("owner")?;
    let listener = o
        .register_listener(o.service(0).require("service")?)
        .require("actual bound")?;
    assert_eq!(o.startup_next(), Ok(false));
    let arm = o.take_listener().require("epoch")?.require("arm")?;
    o.listener_applied(arm.ticket).require("actual arm")?;
    let old = o
        .readiness(listener)
        .require("listener")?
        .require("registration")?;
    o.demand(old)
        .require("actual one-shot readiness, no accept")?;
    let (ticket, child, _) = next_spawn(&mut o)?;
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Admitted, 1)
            .require("actual child")?
            .resource_closures,
        0
    );
    assert_eq!(
        o.reaped(child, Exit::Exited(0), 2)
            .require("actual wait")?
            .resource_closures,
        0
    );
    let arm = o
        .take_listener()
        .require("epoch")?
        .require("rearm after clean exit")?;
    o.listener_applied(arm.ticket).require("actual rearm")?;
    let fresh = o
        .readiness(listener)
        .require("listener")?
        .require("fresh readiness")?;
    assert_ne!(old, fresh);
    assert_eq!(o.demand(old), Err(Error::Stale));
    assert!(
        o.take_native()
            .require("stale event grants no spawn")?
            .is_none()
    );
    o.demand(fresh).require("new registration may launch")?;
    assert!(matches!(
        o.take_native().require("epoch")?,
        Some(NativeEffect::Spawn { .. })
    ));
    Ok(())
}
#[test]
fn startup_gate_waits_all_real_attempts_and_does_not_replay_service_snapshot() -> TestResult {
    let specs = [
        ServiceSpec {
            immediate: true,
            ..SPECS[0]
        },
        ServiceSpec {
            immediate: true,
            ..SPECS[1]
        },
    ];
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut listeners = [];
    let mut data = [0; 128];
    let mut frames = [FrameSlot::new(&mut data)];
    let mut o = Owner::new(
        &mut scope,
        &specs,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("owner")?;
    assert_eq!(o.phase(), Phase::Configuring);
    assert_eq!(o.connect(), Err(Error::Busy));
    assert_eq!(o.startup_next(), Ok(true));
    assert_eq!(o.connect(), Err(Error::Busy));
    let (ticket, _, first) = next_spawn(&mut o)?;
    assert_eq!(first, o.service(0).require("first")?);
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Failed, 1)
            .require("actual failed attempt")?
            .resource_closures,
        0
    );
    assert_eq!(o.connect(), Err(Error::Busy));
    assert_eq!(o.startup_next(), Ok(true));
    let (ticket, _, second) = next_spawn(&mut o)?;
    assert_eq!(second, o.service(1).require("second")?);
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Admitted, 2)
            .require("actual admitted attempt")?
            .resource_closures,
        0
    );
    assert_eq!(o.connect(), Err(Error::Busy));
    assert_eq!(o.startup_next(), Ok(false));
    assert_eq!(o.phase(), Phase::Serving);
    let c = o.connect().require("only now accepts")?;
    o.monitor(c).require("monitor")?;
    let frame = o.frame().require("only initial arm dummy")?;
    let done = frame.ticket;
    assert_eq!(
        frame.bytes,
        &[0, 12, 0, 11, 0, 0, 0, 0, b'a', b'r', b'm', 0]
    );
    o.release_frame(done).require("actual host handoff")?;
    assert!(o.frame().is_none());
    assert_eq!(
        o.info(second)
            .require("source state still retained")?
            .status,
        ServiceStatus::STARTED
    );
    Ok(())
}
#[test]
fn real_timer_registration_firing_clock_regression_and_cancel_are_distinct() -> TestResult {
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new(), ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut listeners = [];
    let mut a = [0; 128];
    let mut b = [0; 128];
    let mut frames = [FrameSlot::new(&mut a), FrameSlot::new(&mut b)];
    let mut o = Owner::new(
        &mut scope,
        &SPECS,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("owner")?;
    assert_eq!(o.startup_next(), Ok(false));
    let c = o.connect().require("client")?;
    o.start(c, WireId(1), b"first").require("start")?;
    let (ticket, child, _) = next_spawn(&mut o)?;
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Admitted, 1)
            .require("actual child")?
            .resource_closures,
        0
    );
    assert_eq!(
        o.reaped(child, Exit::Exited(9), 10)
            .require("actual child wait")?
            .resource_closures,
        0
    );
    let immediate = o
        .take_timer()
        .require("epoch")?
        .require("immediate IDLE request")?;
    assert_eq!(immediate.action, TimerAction::Arm { at_utc: 10 });
    assert_eq!(
        o.timer_fired(immediate.id),
        Err(Error::Stale),
        "intent alone is not a registered task"
    );
    assert!(o.timer_current(immediate.ticket));
    assert!(o.take_timer().require("retained lease")?.is_none());
    o.timer_applied(immediate.ticket)
        .require("actual registered")?;
    o.timer_fired(immediate.id).require("actual fired")?;
    assert_eq!(o.restart(10), Ok(Some(1010)));
    let future = o.take_timer().require("epoch")?.require("future task")?;
    assert_ne!(future.id, immediate.id);
    o.timer_applied(future.ticket)
        .require("actual future task")?;
    assert_eq!(o.timer_fired(immediate.id), Err(Error::Stale));
    o.timer_fired(future.id)
        .require("actual task fired although UTC regressed")?;
    assert_eq!(
        o.restart(5),
        Ok(Some(1010)),
        "source rechecks UTC and schedules remaining time"
    );
    let rearm = o
        .take_timer()
        .require("epoch")?
        .require("new task after clock regression")?;
    assert_ne!(future.id, rearm.id);
    o.timer_applied(rearm.ticket).require("actual rearm")?;
    o.begin_shutdown(6);
    assert!(!o.timer_drained());
    assert!(o.take_runtime_shutdown().is_none());
    let cancel = o
        .take_timer()
        .require("cancel uses existing task")?
        .require("cancel")?;
    assert_eq!(cancel.id, rearm.id);
    assert_eq!(cancel.action, TimerAction::Cancel);
    assert!(o.take_timer().require("lease")?.is_none());
    assert_eq!(
        o.timer_aborted(cancel.ticket),
        Err(Error::Stale),
        "cannot abandon actual task cancellation"
    );
    assert!(o.timer_current(cancel.ticket));
    o.timer_applied(cancel.ticket)
        .require("actual task cancellation")?;
    assert!(o.timer_drained());
    assert_eq!(o.timer_fired(rearm.id), Err(Error::Stale));
    let final_close = o
        .take_runtime_shutdown()
        .require("all real resources drained")?;
    assert!(o.take_runtime_shutdown().is_none());
    assert_ne!(o.phase(), Phase::Closed);
    o.runtime_shutdown_applied(final_close)
        .require("actual generic runtime close")?;
    assert_eq!(o.phase(), Phase::Closed);
    assert_eq!(o.runtime_shutdown_applied(final_close), Err(Error::Stale));
    Ok(())
}
#[test]
fn foreign_scopes_with_identical_slot_generations_cannot_authorize_other_owner() -> TestResult {
    let mut scope1 = OwnerScope::new();
    let mut scope2 = OwnerScope::new();
    let mut s1 = [ServiceSlot::new(), ServiceSlot::new()];
    let mut s2 = [ServiceSlot::new(), ServiceSlot::new()];
    let mut c1 = [ClientSlot::new()];
    let mut c2 = [ClientSlot::new()];
    let mut l1 = [];
    let mut l2 = [];
    let mut a = [0; 128];
    let mut b = [0; 128];
    let mut f1 = [FrameSlot::new(&mut a)];
    let mut f2 = [FrameSlot::new(&mut b)];
    let mut one = Owner::new(
        &mut scope1,
        &SPECS,
        &mut s1,
        &mut c1,
        &mut l1,
        &mut f1,
        ArmAbi::U64Align8,
    )
    .require("one")?;
    let mut two = Owner::new(
        &mut scope2,
        &SPECS,
        &mut s2,
        &mut c2,
        &mut l2,
        &mut f2,
        ArmAbi::U64Align8,
    )
    .require("two")?;
    assert_eq!(one.startup_next(), Ok(false));
    assert_eq!(two.startup_next(), Ok(false));
    let first = one.connect().require("same slot/gen one")?;
    let second = two.connect().require("same slot/gen two")?;
    assert_ne!(first, second);
    let mut set = std::collections::HashSet::new();
    assert!(set.insert(first));
    assert!(set.insert(second));
    assert_eq!(
        set.len(),
        2,
        "Hash/Eq use scope pointer, not identical marker bytes"
    );
    assert_eq!(two.test(first), Err(Error::Stale));
    assert_eq!(
        two.info(one.service(0).require("one id")?),
        Err(Error::Stale)
    );
    one.start(first, WireId(1), b"first").require("one start")?;
    two.start(second, WireId(1), b"first")
        .require("two start")?;
    let (ticket1, child1, _) = next_spawn(&mut one)?;
    let (ticket2, child2, _) = next_spawn(&mut two)?;
    assert_ne!(ticket1, ticket2);
    assert_ne!(child1, child2);
    assert_eq!(
        two.spawned(ticket1, SpawnOutcome::Admitted, 1),
        Err(Error::Stale)
    );
    assert_eq!(
        two.spawned(ticket2, SpawnOutcome::Admitted, 1)
            .require("actual own child")?
            .resource_closures,
        0
    );
    assert_eq!(
        one.spawned(ticket1, SpawnOutcome::Admitted, 1)
            .require("actual other child")?
            .resource_closures,
        0
    );
    assert_eq!(two.reaped(child1, Exit::Exited(0), 2), Err(Error::Stale));
    assert_eq!(
        two.info(two.service(0).require("two service")?)
            .require("still owned running")?
            .status,
        ServiceStatus::STARTED
    );
    let old = one.frame().require("one leased frame")?.ticket;
    let current = two.frame().require("two matching slot/gen frame")?.ticket;
    assert_ne!(old, current);
    assert_eq!(two.release_frame(old), Err(Error::Stale));
    two.release_frame(current).require("own frame valid")?;
    Ok(())
}
#[test]
fn foreign_readiness_listener_timer_and_runtime_shutdown_leases_are_rejected() -> TestResult {
    let mut scope1 = OwnerScope::new();
    let mut scope2 = OwnerScope::new();
    let mut s1 = [ServiceSlot::new(), ServiceSlot::new()];
    let mut s2 = [ServiceSlot::new(), ServiceSlot::new()];
    let mut c1 = [];
    let mut c2 = [];
    let mut l1 = [ListenerSlot::new()];
    let mut l2 = [ListenerSlot::new()];
    let mut f1 = [];
    let mut f2 = [];
    let mut one = Owner::new(
        &mut scope1,
        &SPECS,
        &mut s1,
        &mut c1,
        &mut l1,
        &mut f1,
        ArmAbi::U64Align8,
    )
    .require("one")?;
    let mut two = Owner::new(
        &mut scope2,
        &SPECS,
        &mut s2,
        &mut c2,
        &mut l2,
        &mut f2,
        ArmAbi::U64Align8,
    )
    .require("two")?;
    let lid1 = one
        .register_listener(one.service(0).require("one service")?)
        .require("one actual bound")?;
    let lid2 = two
        .register_listener(two.service(0).require("two service")?)
        .require("two actual bound")?;
    assert_eq!(one.startup_next(), Ok(false));
    assert_eq!(two.startup_next(), Ok(false));
    let arm1 = one.take_listener().require("epoch")?.require("arm one")?;
    let arm2 = two.take_listener().require("epoch")?.require("arm two")?;
    assert_eq!(two.listener_applied(arm1.ticket), Err(Error::Stale));
    one.listener_applied(arm1.ticket)
        .require("actual one arm")?;
    two.listener_applied(arm2.ticket)
        .require("actual two arm")?;
    let ready1 = one
        .readiness(lid1)
        .require("listener")?
        .require("one registration")?;
    let ready2 = two
        .readiness(lid2)
        .require("listener")?
        .require("two registration")?;
    assert_eq!(two.readiness(lid1), Err(Error::Stale));
    assert_eq!(two.demand(ready1), Err(Error::Stale));
    one.demand(ready1).require("one actual callback")?;
    two.demand(ready2).require("two actual callback")?;
    let (st1, child1, _) = next_spawn(&mut one)?;
    let (st2, child2, _) = next_spawn(&mut two)?;
    assert_eq!(
        one.spawned(st1, SpawnOutcome::Admitted, 1)
            .require("actual one child")?
            .resource_closures,
        0
    );
    assert_eq!(
        two.spawned(st2, SpawnOutcome::Admitted, 1)
            .require("actual two child")?
            .resource_closures,
        0
    );
    assert_eq!(
        one.reaped(child1, Exit::Exited(7), 5)
            .require("actual one wait")?
            .resource_closures,
        0
    );
    assert_eq!(
        two.reaped(child2, Exit::Exited(7), 5)
            .require("actual two wait")?
            .resource_closures,
        0
    );
    let timer1 = one
        .take_timer()
        .require("epoch")?
        .require("one IDLE task")?;
    let timer2 = two
        .take_timer()
        .require("epoch")?
        .require("two IDLE task")?;
    assert_eq!(two.timer_applied(timer1.ticket), Err(Error::Stale));
    one.timer_applied(timer1.ticket)
        .require("actual task one")?;
    two.timer_applied(timer2.ticket)
        .require("actual task two")?;
    assert_eq!(two.timer_fired(timer1.id), Err(Error::Stale));
    assert!(!two.timer_drained());
    one.begin_shutdown(6);
    two.begin_shutdown(6);
    let cancel1 = one.take_timer().require("cancel")?.require("one cancel")?;
    let cancel2 = two.take_timer().require("cancel")?.require("two cancel")?;
    assert_eq!(two.timer_applied(cancel1.ticket), Err(Error::Stale));
    one.timer_applied(cancel1.ticket)
        .require("actually canceled one")?;
    two.timer_applied(cancel2.ticket)
        .require("actually canceled two")?;
    let close1 = one.take_listener().require("close")?.require("one close")?;
    let close2 = two.take_listener().require("close")?.require("two close")?;
    assert_eq!(two.listener_applied(close1.ticket), Err(Error::Stale));
    one.listener_applied(close1.ticket)
        .require("actually closed one")?;
    two.listener_applied(close2.ticket)
        .require("actually closed two")?;
    let final1 = one.take_runtime_shutdown().require("one runtime")?;
    let final2 = two.take_runtime_shutdown().require("two runtime")?;
    assert_eq!(two.runtime_shutdown_applied(final1), Err(Error::Stale));
    assert_eq!(two.phase(), Phase::Draining);
    one.runtime_shutdown_applied(final1)
        .require("actual one runtime shutdown")?;
    two.runtime_shutdown_applied(final2)
        .require("actual two runtime shutdown")?;
    Ok(())
}

#[test]
fn empty_configured_service_name_is_not_rejected_by_an_extra_private_policy() -> TestResult {
    let specs = [ServiceSpec {
        name: b"",
        binary: b"b",
        command: b"prepared",
        immediate: false,
        pipe_control: false,
    }];
    let mut scope = OwnerScope::new();
    let mut services = [ServiceSlot::new()];
    let mut clients = [ClientSlot::new()];
    let mut listeners = [];
    let mut bytes = [0; 64];
    let mut frames = [FrameSlot::new(&mut bytes)];
    let mut o = Owner::new(
        &mut scope,
        &specs,
        &mut services,
        &mut clients,
        &mut listeners,
        &mut frames,
        ArmAbi::U64Align8,
    )
    .require("official configuration API permits empty section name")?;
    assert_eq!(o.startup_next(), Ok(false));
    let c = o.connect().require("client")?;
    let mut request = [0; 17];
    gnunet_arm_core::wire::Request::Start {
        reserved: 0,
        id: WireId(41),
        service: b"",
    }
    .encode(&mut request)
    .require("final NUL only is a valid START suffix")?;
    o.receive(c, &request, 0, &mut [])
        .require("empty name found")?;
    let (ticket, _, service) = next_spawn(&mut o)?;
    assert_eq!(o.info(service).require("source section name")?.name, b"");
    assert_eq!(
        o.spawned(ticket, SpawnOutcome::Failed, 1)
            .require("actual host failure input")?
            .resource_closures,
        0
    );
    let frame = o.frame().require("official start-failed reply")?;
    let reply = gnunet_arm_core::wire::ResultReply::decode(ArmAbi::U64Align8, frame.bytes)
        .require("reply")?;
    assert_eq!(reply.id, WireId(41));
    assert_eq!(
        reply.result,
        gnunet_arm_core::wire::ResultCode::START_FAILED
    );
    Ok(())
}

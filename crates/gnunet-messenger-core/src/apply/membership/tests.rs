//! Session rotation and signed ancestry bookkeeping after authentication.
use super::*;
use crate::{
    HistoryCell, Instance, SessionCell,
    model::{insert_session_fixture, node, session, structural_core},
    wire::envelope::Kind,
};

fn refresh_hpke(byte: u8) -> SessionChange {
    SessionChange::Key {
        public: [3; 36],
        hpke: [byte; 36],
    }
}

fn room_state<'id>(core: &mut Core<'id>) -> Result<(Slot, Slot, Slot), Error> {
    let contact = crate::model::insert_contact_fixture(
        core,
        ContactRow {
            key: [3; 36],
            name: None,
            anonymous_context: None,
            local: false,
            canonical: true,
        },
    )?;
    let room = core.room([1; 64], None)?;
    let r = room.slot;
    let brand = core.instance;
    let mut member = session(1, 1)?;
    member.contact = contact;
    member.first_bound = [1; 64];
    member.last_bound = [1; 64];
    let member = insert_session_fixture(core, r, member)?;
    let row = core.rooms.get_mut(r)?;
    let mut join = node(brand, 1, 0, 1, 1, 1)?;
    join.kind = Kind::JOIN;
    join.semantic_kind = Kind::JOIN;
    join.auth.as_mut().ok_or(Fault::Conflict)?.session = Some(member);
    join.complete = true;
    row.insert_node(join)?;
    let mut refresh = node(brand, 2, 1, 1, 1, 2)?;
    refresh.kind = Kind::KEY;
    refresh.semantic_kind = Kind::KEY;
    refresh.semantic_applied = false;
    refresh.auth.as_mut().ok_or(Fault::Conflict)?.session = Some(member);
    let refresh = row.insert_node(refresh)?;
    Ok((r, member, refresh))
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible public structural-state setup with transition assertions"
)]
fn same_signer_hpke_refresh_and_cached_auth_follow_the_actual_key_ancestry() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut cells = [HistoryCell::EMPTY; 16];
    let mut core = structural_core(&mut instance)?;
    core.ancestry = Some(HistoryWorkspace::from_cells(&mut cells)?);
    let (r, original, refresh) = room_state(&mut core)?;
    core.switch_session(r, refresh, refresh_hpke(5), None)?;
    let room = core.rooms.get(r)?;
    let (current, _) = room
        .find_session(room.sessions.get(original)?.key.successor()?)
        .ok_or(Fault::Conflict)?;
    assert_eq!(core.rooms.get(r)?.sessions.get(original)?.hpke, [4; 36]);
    assert_eq!(core.rooms.get(r)?.sessions.get(current)?.hpke, [5; 36]);
    assert_eq!(
        core.rooms.get(r)?.sessions.get(current)?.key.generation(),
        2
    );
    // Complete the caller's original apply_one boundary; the first accepted
    // KEY's own historical authentication must remain the original generation.
    core.rooms
        .get_mut(r)?
        .history
        .get_mut(refresh)?
        .semantic_applied = true;
    // Later member bounds do not replace the original KEY edge.
    core.rooms
        .get_mut(r)?
        .sessions
        .get_mut(original)?
        .last_bound = [5; 64];
    let brand = core.instance;
    let mut bridge = node(brand, 3, 2, 1, 2, 3)?;
    bridge.auth.as_mut().ok_or(Fault::Conflict)?.session = Some(current);
    core.rooms.get_mut(r)?.insert_node(bridge)?;
    let mut second = node(brand, 4, 2, 1, 1, 4)?;
    second.kind = Kind::KEY;
    second.semantic_kind = Kind::KEY;
    second.semantic_applied = false;
    second.parents[1] = [3; 64]; // An actual diamond; visit each Slot only once.
    // Represents a verified response cached before the first KEY was applied.
    second.auth.as_mut().ok_or(Fault::Conflict)?.session = Some(original);
    let second = core.rooms.get_mut(r)?.insert_node(second)?;
    let cached = core
        .rooms
        .get(r)?
        .history
        .get(second)?
        .auth
        .ok_or(Fault::Conflict)?;
    let baseline = core.charged_bytes();
    core.limits.total_bytes = baseline;
    assert!(core.key_successor(r, second, cached, None)? == current);
    let rotation = || SessionChange::Key {
        public: [7; 36],
        hpke: [6; 36],
    };
    let exact = baseline + core::mem::size_of::<SessionCell>();
    core.limits.total_bytes = exact - 1;
    assert_eq!(
        core.switch_session(r, second, rotation(), None),
        Err(Fault::Capacity.into()),
    );
    let row = core.rooms.get(r)?;
    assert!(row.sessions.get(current)?.transition.is_none());
    assert_eq!(row.sessions.get(current)?.phase, SessionPhase::Active);
    let contact = row.sessions.get(current)?.contact;
    assert_eq!(core.contacts.get(contact)?.key, cached.public);
    let retained = row.history.get(second)?.auth.ok_or(Fault::Conflict)?;
    assert!(retained.session == cached.session && retained.owner == cached.owner);
    assert_eq!(retained.public, cached.public);
    assert_eq!(retained.peer, cached.peer);
    assert_eq!(core.charged_bytes(), baseline);

    core.limits.total_bytes = exact;
    core.switch_session(r, second, rotation(), None)?;
    assert_eq!(core.charged_bytes(), exact);
    let row = core.rooms.get(r)?;
    let (latest, _) = row
        .find_session(row.sessions.get(current)?.key.successor()?)
        .ok_or(Fault::Conflict)?;
    assert_eq!(row.sessions.get(latest)?.key.generation(), 3);
    assert_eq!(row.sessions.get(latest)?.hpke, [6; 36]);
    assert_eq!(row.sessions.get(latest)?.public, [7; 36]);
    assert_eq!(core.contacts.get(contact)?.key, [7; 36]);
    assert!(
        row.history
            .get(refresh)?
            .auth
            .ok_or(Fault::Conflict)?
            .session
            == Some(original)
    );
    assert!(
        row.history
            .get(second)?
            .auth
            .ok_or(Fault::Conflict)?
            .session
            == Some(current)
    );
    assert!(
        row.history.get(second)?.auth.ok_or(Fault::Conflict)?.owner
            == Some(owner(row.sessions.get(current)?))
    );
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Fallible public structural-state setup with refusal assertions"
)]
fn exact_key_unauthenticated_and_unproven_old_branch_do_not_change_the_active_key()
-> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    let (r, original, refresh) = room_state(&mut core)?;
    assert_eq!(
        core.switch_session(r, refresh, refresh_hpke(4), None),
        Err(Fault::Replay.into())
    );
    let auth = core.rooms.get_mut(r)?.history.get_mut(refresh)?.auth.take();
    assert_eq!(
        core.switch_session(r, refresh, refresh_hpke(5), None),
        Err(Fault::Authentication.into())
    );
    core.rooms.get_mut(r)?.history.get_mut(refresh)?.auth = auth;
    core.switch_session(r, refresh, refresh_hpke(5), None)?;
    core.rooms
        .get_mut(r)?
        .history
        .get_mut(refresh)?
        .semantic_applied = true;
    let room = core.rooms.get(r)?;
    let (current, _) = room
        .find_session(room.sessions.get(original)?.key.successor()?)
        .ok_or(Fault::Conflict)?;
    let brand = core.instance;
    let mut branch = node(brand, 5, 1, 1, 1, 3)?;
    branch.kind = Kind::KEY;
    branch.semantic_kind = Kind::KEY;
    branch.semantic_applied = false;
    branch.auth.as_mut().ok_or(Fault::Conflict)?.session = Some(original);
    let branch = core.rooms.get_mut(r)?.insert_node(branch)?;
    let baseline = core.charged_bytes();
    // A fresh hash, equal public identity, and later arrival cannot authorize
    // forwarding an old branch across a KEY absent from its signed ancestry.
    assert_eq!(
        core.switch_session(r, branch, refresh_hpke(6), None),
        Err(Fault::Replay.into())
    );
    assert_eq!(core.charged_bytes(), baseline);
    core.rooms.get_mut(r)?.history.get_mut(branch)?.parents[0] = [9; 64];
    assert_eq!(
        core.switch_session(r, branch, refresh_hpke(6), None),
        Err(Fault::NotReady.into())
    );
    assert_eq!(core.charged_bytes(), baseline);
    let row = core.rooms.get(r)?;
    assert_eq!(row.sessions.len(), 2);
    assert_eq!(row.sessions.get(current)?.hpke, [5; 36]);
    assert!(
        row.history
            .get(branch)?
            .auth
            .ok_or(Fault::Conflict)?
            .session
            == Some(original)
    );
    Ok(())
}

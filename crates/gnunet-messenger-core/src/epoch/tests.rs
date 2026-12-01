use crate::{model::structural_core, room_tables::EpochCell};

use super::*;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the charged capacity and live snapshots across a refused admission"
)]
fn epoch_growth_reserves_its_slot_without_displacing_the_membership_snapshot() -> Result<(), Error>
{
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    core.mode = Mode::Service;
    let room = core.room([1; 64], None)?;
    let contact = ContactKey {
        index: 0,
        generation: core::num::NonZeroU64::MIN,
    };
    let first = [2; 64];
    let second = [3; 64];
    let join = |hash, parent| EpochDraft {
        hash,
        parents: [parent, [0; 64]],
        mutation: EpochMutation::Join(contact),
    };
    assert_eq!(core.rooms.get(room.slot)?.epochs.bytes()?, 0);
    let first_slot = core.admit_epoch(room.slot, join(first, [0; 64]), ArchivedEpochs::Empty)?;

    let before = core.charged_bytes();
    let one_slot = core::mem::size_of::<EpochCell>();
    let members = members::MemberArena::required_bytes(1)?;
    let exact = before + one_slot + members;
    core.limits.total_bytes = exact - 1;
    assert!(matches!(
        core.admit_epoch(room.slot, join(second, first), ArchivedEpochs::Empty),
        Err(Error::Protocol(Fault::Capacity))
    ));
    let row = core.rooms.get(room.slot)?;
    assert_eq!(row.epochs.bytes()?, one_slot);
    assert!(row.find_epoch(&second).is_none());
    assert_eq!(core.charged_bytes(), before);

    core.limits.total_bytes = exact;
    let second_slot = core.admit_epoch(room.slot, join(second, first), ArchivedEpochs::Empty)?;
    let row = core.rooms.get(room.slot)?;
    assert_eq!(core.charged_bytes(), exact);
    for (hash, at) in [(first, first_slot), (second, second_slot)] {
        assert!(row.find_epoch(&hash) == Some(at));
        let epoch = row.epochs.get(at)?;
        assert!(epoch.is_complete());
        assert!(row.epoch_members(epoch).eq([contact]));
    }
    Ok(())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert the delayed charge and publication of an immutable member snapshot"
)]
fn late_epoch_spends_member_credit_only_when_its_parents_are_ready() -> Result<(), Error> {
    let mut instance = Instance::new();
    let mut core = structural_core(&mut instance)?;
    core.mode = Mode::Service;
    let room = core.room([1; 64], None)?;
    let contact = ContactKey {
        index: 0,
        generation: core::num::NonZeroU64::MIN,
    };
    let parent = [2; 64];
    let merged = [3; 64];
    while core.pop_event().is_some() {}
    let before = core.charged_bytes();
    let pending = core.admit_epoch(
        room.slot,
        EpochDraft {
            hash: merged,
            parents: [parent, [0; 64]],
            mutation: EpochMutation::Merge,
        },
        ArchivedEpochs::Empty,
    )?;
    assert_eq!(
        core.charged_bytes(),
        before + core::mem::size_of::<EpochCell>()
    );
    assert!(!core.refresh_epoch(room.slot, ArchivedEpochs::Empty)?);
    assert!(!core.has_work(room)?);

    core.admit_epoch(
        room.slot,
        EpochDraft {
            hash: parent,
            parents: [[0; 64]; 2],
            mutation: EpochMutation::Join(contact),
        },
        ArchivedEpochs::Empty,
    )?;
    let before = core.charged_bytes();
    core.limits.total_bytes = before;
    assert!(core.has_work(room)?);
    assert_eq!(
        core.refresh_epoch(room.slot, ArchivedEpochs::Empty),
        Err(Fault::Capacity.into())
    );
    assert_eq!(core.charged_bytes(), before);
    assert!(
        !core
            .rooms
            .get(room.slot)?
            .epochs
            .get(pending)?
            .is_complete()
    );
    assert!(core.pop_event().is_none());

    core.limits.total_bytes += members::MemberArena::required_bytes(1)?;
    assert!(core.refresh_epoch(room.slot, ArchivedEpochs::Empty)?);
    assert_eq!(core.charged_bytes(), core.limits.total_bytes);
    let row = core.rooms.get(room.slot)?;
    let epoch = row.epochs.get(pending)?;
    assert!(epoch.is_complete() && row.epoch_members(epoch).eq([contact]));
    assert!(matches!(core.pop_event(), Some(Event::EpochChanged(_, hash)) if hash == merged));
    Ok(())
}

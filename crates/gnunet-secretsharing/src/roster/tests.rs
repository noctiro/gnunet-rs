use super::*;

fn finish(check: &mut RosterCheck) -> Result<Roster, Error> {
    for _ in 0..512 {
        if check.advance(1)? == Progress::Ready {
            return check.take_result();
        }
    }
    Err(Error::NotReady)
}

fn member(identity: u8, original_index: u16) -> Participant {
    Participant {
        peer: [identity; 32],
        original_index,
        sigma: Subgroup::identity(),
    }
}

#[test]
fn checked_peer_index_keeps_original_positions_and_charges_its_capacity() -> Result<(), Error> {
    let members = [
        member(9, 2),
        member(3, u16::MAX),
        member(5, 0),
        member(12, 7),
        member(1, 4),
        member(11, 3),
        member(4, 8),
        member(2, 6),
        member(13, 1),
    ];
    let bytes = RosterBuilder::storage_bytes(members.len())?;
    let limits = Limits {
        retained_bytes: bytes,
        ..Limits::default()
    };
    let mut builder = RosterBuilder::with_capacity(members.len(), limits)?;
    assert_eq!(builder.retained_bytes()?, bytes);
    for row in members {
        builder.push(row)?;
    }
    assert_eq!(builder.push(member(4, 6)), Err(Error::Capacity));
    let mut check = builder.check(2, Subgroup::identity())?;
    assert_eq!(check.advance(1)?, Progress::Advanced);
    let roster = finish(&mut check)?;
    assert!(matches!(check.take_result(), Err(Error::Finished)));
    assert_eq!(roster.retained_bytes()?, bytes);
    assert!(roster.peers().copied().eq(members.map(|row| row.peer)));
    for (position, row) in members.iter().enumerate() {
        assert_eq!(
            roster
                .find(&row.peer)
                .map(|(at, found)| (at, found.original_index)),
            Some((position, row.original_index))
        );
    }
    assert!(roster.find(&[8; 32]).is_none());
    let limits = Limits {
        retained_bytes: bytes - 1,
        ..limits
    };
    assert!(matches!(
        RosterBuilder::with_capacity(members.len(), limits),
        Err(Error::Capacity)
    ));
    Ok(())
}

#[test]
fn duplicates_in_either_column_never_become_a_checked_roster() -> Result<(), Error> {
    let variants = [member(1, 8), member(2, 5)];
    for duplicate in variants {
        let mut check = Roster::check(
            alloc::vec![member(1, 5), member(8, 1), duplicate],
            2,
            Subgroup::identity(),
            Limits::default(),
        )?;
        assert!(matches!(finish(&mut check), Err(Error::Roster)));
        check.cancel();
        assert!(matches!(check.take_result(), Err(Error::Roster)));
    }
    Ok(())
}

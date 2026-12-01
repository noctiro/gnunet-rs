use super::*;

fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Conflict) }
}

#[test]
fn evicted_aliases_and_old_callbacks_cannot_follow_a_reused_slot() -> Result<(), Error> {
    let mut book = Book::new(8)?;
    let span = Span { start: 0, end: 120 };
    let coverage = Coverage::new(span.end, 0)?;
    let first = book.prepare(None, 7, 2, [9; 16], span)?;
    let id = first.id();
    let mut mid = [1; 8];
    book.commit(first, mid, 100, 0, false)?;
    let mut independent_uuid = [8; 16];
    independent_uuid[8..].fill(12);
    let independent = book.prepare(None, 11, 3, independent_uuid, span)?;
    book.commit(independent, [2; 8], 100, 0, true)?;

    check(book.acknowledged(3, [9; 16], 25, 200).is_none())?;
    check(
        book.acknowledged(2, [9; 16], 25, 200)
            .is_some_and(|ack| ack.job == 7 && ack.span == span && ack.rtt == Some(75)),
    )?;
    let narrowed = Span { start: 4, end: 70 };
    for (turn, alias) in [6, 12, 4, 11, 2].into_iter().enumerate() {
        let now = (turn as u64 + 1) * (MAX_RTO + 100);
        check(book.next(7, now, &coverage).is_none())?;
        book.local_done(id, mid);
        let retry = book.next(7, now, &coverage).ok_or(Error::NotReady)?;
        check(retry.record == id && retry.span == span && retry.uuid.is_none())?;
        let next = book.prepare(Some(retry), 7, 2, [alias; 16], narrowed)?;
        mid = [alias; 8];
        book.commit(next, mid, now, 0, false)?;
    }

    check(book.unique([9; 16]) && book.unique([6; 16]))?;
    for alias in [12, 4, 11, 2] {
        check(!book.unique([alias; 16]))?;
        check(
            book.acknowledged(2, [alias; 16], 0, u64::MAX)
                .is_some_and(|ack| ack.job == 7 && ack.span == narrowed && ack.rtt.is_none()),
        )?;
    }

    book.remove_job(7);
    check(book.len() == 1 && book.unique([12; 16]) && book.unique([2; 16]))?;
    let replacement = book.prepare(None, 13, 2, [10; 16], span)?;
    let new_id = replacement.id();
    check(new_id.slot == id.slot && new_id != id)?;
    book.commit(replacement, mid, 200, 0, true)?;
    book.local_done(id, mid);
    check(book.next(13, MAX_RTO, &coverage).is_none())?;
    book.local_done(new_id, mid);
    check(
        book.next(13, MAX_RTO, &coverage)
            .is_some_and(|retry| retry.record == new_id && retry.uuid == Some([10; 16])),
    )?;
    check(
        book.acknowledged(3, independent_uuid, 0, 200)
            .is_some_and(|ack| ack.job == 11)
            && book.acknowledged(2, independent_uuid, 0, 200).is_none(),
    )
}

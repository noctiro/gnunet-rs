use super::{InputProgress, scan_inputs};
use gnunet_types::Error;

fn check(condition: bool) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

#[test]
fn working_and_learning_heads_cannot_hide_an_original_ready_input() -> Result<(), Error> {
    let states = [
        InputProgress::Working,
        InputProgress::LearnReady,
        InputProgress::Retiring,
        InputProgress::DeliveryReady,
    ];
    let mut cursor = 0;
    let mut visits = Vec::new();
    let progressed = scan_inputs(&mut cursor, states.len(), |index| {
        visits.push(index);
        Ok::<_, Error>(matches!(
            states.get(index),
            Some(InputProgress::DeliveryReady)
        ))
    })?;
    check(progressed && visits == [0, 1, 2, 3] && cursor == 0)
}

#[test]
fn temporary_completion_and_delivery_refusals_preserve_other_candidates() -> Result<(), Error> {
    let states = [
        InputProgress::Finished,
        InputProgress::DeliveryReady,
        InputProgress::Working,
        InputProgress::DeliveryReady,
        InputProgress::DeliveryReady,
    ];
    let mut cursor = 0;
    let mut attempted = Vec::new();
    let progressed = scan_inputs(&mut cursor, states.len(), |index| -> Result<_, Error> {
        match states.get(index).ok_or(Error::Stale)? {
            InputProgress::Finished | InputProgress::DeliveryReady => {
                attempted.push(index);
                // The first two original owners are temporarily blocked; the
                // fourth has independent actual room and succeeds.
                Ok(index == 3)
            }
            _ => Ok(false),
        }
    })?;
    check(progressed && attempted == [0, 1, 3] && cursor == 4)?;
    let mut next = None;
    check(scan_inputs(&mut cursor, states.len(), |index| {
        next = Some(index);
        Ok::<_, Error>(true)
    })?)?;
    check(next == Some(4) && cursor == 0)
}

#[test]
fn complete_blocked_input_scan_reports_no_progress_and_keeps_a_finite_cursor() -> Result<(), Error>
{
    let mut cursor = 2;
    let mut visits = Vec::new();
    check(!scan_inputs(&mut cursor, 4, |index| {
        visits.push(index);
        Ok::<_, Error>(false)
    })?)?;
    check(visits == [2, 3, 0, 1] && cursor == 2)?;
    check(!scan_inputs(&mut cursor, 0, |_| {
        Err::<bool, _>(Error::Stale)
    })?)?;
    check(cursor == 2)
}

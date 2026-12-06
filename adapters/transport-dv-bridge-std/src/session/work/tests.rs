use super::{NonZeroUsize, Pass, WorkClass};
use gnunet_types::Error;

fn check(condition: bool) -> Result<(), Error> {
    if condition {
        Ok(())
    } else {
        Err(Error::Conflict)
    }
}

#[test]
fn every_legal_quantum_finishes_an_idle_class_pass_then_stops_continuations() -> Result<(), Error> {
    let order = [
        WorkClass::SyncTopology,
        WorkClass::Receive,
        WorkClass::Schedule,
        WorkClass::Transmit,
        WorkClass::PollActor,
        WorkClass::Output,
        WorkClass::Input,
    ];
    for quantum in 1..=64 {
        let mut scan = Pass::new(NonZeroUsize::new(quantum).ok_or(Error::InvalidInput)?);
        let mut visits = Vec::new();
        let mut continuations = 0;
        loop {
            scan.begin();
            while let Some(class) = scan.take() {
                visits.push(class);
            }
            if !scan.pending() {
                break;
            }
            continuations += 1;
            check(continuations < order.len())?;
        }
        check(visits == order && continuations == (order.len() - 1) / quantum)?;
        check(!scan.pending() && scan.take().is_none())?;
        // A later real external wake may begin another pass; completion itself
        // never keeps generating a new self-wake.
        scan.begin();
        check(scan.take() == Some(order[0]) && scan.pending())?;
    }
    Ok(())
}

#[test]
fn one_time_readiness_reaches_an_already_scanned_consumer_at_any_quantum() -> Result<(), Error> {
    for quantum in 1..=64 {
        let mut scan = Pass::new(NonZeroUsize::new(quantum).ok_or(Error::InvalidInput)?);
        let mut hinted = false;
        let mut consumed = false;
        let mut visits = 0;
        let mut continuations = 0;
        loop {
            scan.begin();
            while let Some(class) = scan.take() {
                visits += 1;
                // The scheduler ran before the actor produced one readiness
                // transition. Retain a pass without reporting I/O progress.
                if class == WorkClass::PollActor && !hinted {
                    hinted = true;
                    scan.advanced();
                } else if class == WorkClass::Schedule && hinted && !consumed {
                    consumed = true;
                    scan.advanced();
                }
            }
            if !scan.pending() {
                break;
            }
            continuations += 1;
            check(continuations < 17)?;
        }
        check(hinted && consumed && visits == 17 && !scan.pending())?;
    }
    Ok(())
}

#[test]
fn merged_wakes_preserve_child_passes_and_stop_on_stable_terminal_hints() -> Result<(), Error> {
    for quantum in 1..=64 {
        let mut parent = Pass::new(NonZeroUsize::new(quantum).ok_or(Error::InvalidInput)?);
        let mut scheduler = 4usize;
        let mut runtime = 19usize;
        let mut terminal_queries = 0;
        let mut stable_terminal_queries = 0;
        // Initial work, an unchanged terminal-only external wake, then new
        // local work must all obey the same coalesced continuation rule.
        for phase in 0..3 {
            if phase == 2 {
                scheduler = 4;
                runtime = 3;
            }
            let mut polls = 0;
            loop {
                let mut merged_wake = false;
                parent.begin();
                while let Some(class) = parent.take() {
                    let pending = match class {
                        WorkClass::Schedule => {
                            scheduler = scheduler.saturating_sub(quantum);
                            scheduler != 0
                        }
                        WorkClass::PollActor => {
                            if runtime == 0 {
                                stable_terminal_queries += 1;
                            }
                            runtime = runtime.saturating_sub(quantum);
                            // Even after child debt completes, its retained
                            // terminal hints remain queryable, without progress.
                            terminal_queries += 1;
                            runtime != 0
                        }
                        _ => false,
                    };
                    merged_wake |= pending;
                }
                parent.retain_children(scheduler != 0 || runtime != 0);
                merged_wake |= parent.pending();
                polls += 1;
                check(polls < 175)?;
                // The executor delivers at most one wake here, regardless of
                // how many nested callers woke during the previous poll.
                if !merged_wake {
                    break;
                }
            }
            check(scheduler == 0 && runtime == 0 && !parent.pending())?;
        }
        check(terminal_queries > 0 && stable_terminal_queries > 0)?;
    }
    Ok(())
}

#[test]
fn parked_retirement_debt_does_not_spin_parent_and_resumes_after_settlement() -> Result<(), Error> {
    let mut parent = Pass::new(NonZeroUsize::MIN);
    let mut retained = 3usize;
    let mut retiring = true;
    for _ in 0..2 {
        let mut polls = 0;
        loop {
            parent.begin();
            let class = parent.take().ok_or(Error::NotFound)?;
            if class == WorkClass::PollActor && !retiring {
                retained = retained.saturating_sub(1);
            }
            // The child accessor reports only runnable scan debt; retained
            // physical retirement alone is not local work or fake Activity.
            parent.retain_children(!retiring && retained != 0);
            polls += 1;
            check(polls < 28)?;
            if !parent.pending() {
                break;
            }
        }
        if retiring {
            check(retained == 3 && !parent.pending())?;
            retiring = false; // One actual original physical settlement.
        } else {
            check(retained == 0 && !parent.pending())?;
        }
    }
    Ok(())
}

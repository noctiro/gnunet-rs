use super::*;

type Desired = (PeerId, u8);

const fn peer(value: u8) -> PeerId {
    PeerId([value; 32])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Effect {
    Withdraw(u8),
    Install(u8),
}
use Effect::{Install, Withdraw};

#[derive(Default)]
struct Engine {
    calls: Vec<Effect>,
    refuse: Option<Effect>,
}

impl Engine {
    fn observed(&mut self, effect: Effect) -> Result<(), Protocol> {
        self.calls.push(effect);
        if self.refuse == Some(effect) {
            Err(Protocol::WouldBlock)
        } else {
            Ok(())
        }
    }

    fn apply(&mut self, ledger: &mut Ledger<u8>, wanted: &[Desired]) -> Result<bool, Protocol> {
        ledger.reconcile(
            wanted,
            |wanted| &wanted.0,
            4,
            self,
            |engine, original| engine.observed(Withdraw(*original)),
            |engine, wanted, original| {
                if original == Some(&wanted.1) {
                    return Ok(None);
                }
                engine.observed(Install(wanted.1))?;
                Ok(Some(wanted.1))
            },
        )
    }
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assertions check exact Engine and ledger state after each refusal"
)]
fn partial_refusals_keep_each_committed_path_in_order() -> Result<(), Protocol> {
    let mut ledger = Ledger::new();
    let mut engine = Engine::default();
    let first = [(peer(2), 10), (peer(4), 20), (peer(6), 30), (peer(8), 40)];
    assert!(engine.apply(&mut ledger, &first)?);
    let wanted = [(peer(1), 11), (peer(4), 21), (peer(7), 31), (peer(8), 40)];

    engine.calls.clear();
    engine.refuse = Some(Withdraw(30));
    assert_eq!(
        engine.apply(&mut ledger, &wanted),
        Err(Protocol::WouldBlock)
    );
    assert_eq!(engine.calls, [Withdraw(10), Withdraw(30)]);
    assert!(
        ledger
            .iter()
            .map(|(peer, path)| (*peer, *path))
            .eq(first[1..].iter().copied())
    );

    engine.calls.clear();
    engine.refuse = Some(Install(31));
    assert_eq!(
        engine.apply(&mut ledger, &wanted),
        Err(Protocol::WouldBlock)
    );
    assert_eq!(
        engine.calls,
        [Withdraw(30), Install(11), Install(21), Install(31)]
    );
    assert!(
        ledger
            .iter()
            .map(|(peer, path)| (*peer, *path))
            .eq([wanted[0], wanted[1], wanted[3],])
    );
    assert_eq!(ledger.get(&peer(4)), Some(&21));
    assert_eq!(ledger.get(&peer(7)), None);

    engine.calls.clear();
    engine.refuse = None;
    assert!(engine.apply(&mut ledger, &wanted)?);
    assert_eq!(engine.calls, [Install(31)]);
    assert!(ledger.iter().map(|(peer, path)| (*peer, *path)).eq(wanted));
    assert!(!engine.apply(&mut ledger, &wanted)?);
    Ok(())
}

//! Retain original output receipts and index live sends by their ultimate target.
use super::*;
use std::ops::{Index, IndexMut};

pub(super) struct Outputs<'source, 'id, 'pils, J> {
    rows: Receipts<'id, OutputRow<'source, 'id, 'pils, J>>,
    ordered: Positions,
    certifying: Positions,
}

impl<'source, 'id, 'pils, J> Outputs<'source, 'id, 'pils, J> {
    pub(super) fn new(domain: &'id Instance, limit: usize) -> Result<Self, Protocol> {
        Ok(Self {
            rows: Receipts::new(domain, limit)?,
            ordered: Positions::default(),
            certifying: Positions::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn position(&self, token: Token<'_>) -> Result<usize, Protocol> {
        self.rows.position(token)
    }

    pub(super) fn as_slice(&self) -> &[OutputRow<'source, 'id, 'pils, J>] {
        self.rows.as_slice()
    }

    pub(super) fn iter(&self) -> std::slice::Iter<'_, OutputRow<'source, 'id, 'pils, J>> {
        self.rows.iter()
    }

    pub(super) fn reserve(&mut self) -> Result<(), Protocol> {
        self.rows.reserve()
    }

    pub(super) fn reserve_ordered(&mut self) -> Result<(), Protocol> {
        metadata::reserve(&mut self.ordered.0, self.rows.limit())
    }

    pub(super) fn reserve_certification(&mut self, target: PeerId) -> Result<(), Protocol> {
        if self.material_pending(target) {
            return Err(Protocol::WouldBlock);
        }
        metadata::reserve(&mut self.certifying.0, self.rows.limit())
    }

    pub(super) fn push(&mut self, row: OutputRow<'source, 'id, 'pils, J>) {
        let index = self.rows.len();
        self.rows.push(row);
        let rows = self.rows.as_slice();
        if belongs_to_order(&rows[index]) {
            self.ordered.insert(rows, index);
        }
        if is_certifying(&rows[index]) {
            self.certifying.insert(rows, index);
        }
    }

    pub(super) fn material_pending(&self, target: PeerId) -> bool {
        self.certifying
            .first(self.rows.as_slice(), &target)
            .is_some()
    }

    /// Consume one signing phase while leaving the physical order barrier in place.
    pub(super) fn take_work(&mut self, index: usize) -> OutputState<'source, 'id, 'pils> {
        if is_certifying(&self.rows[index]) {
            self.certifying.remove(self.rows.as_slice(), index);
        }
        std::mem::replace(&mut self.rows[index].state, OutputState::Ready)
    }

    pub(super) fn finish(&mut self, index: usize, outcome: WriteOutcome) {
        let rows = self.rows.as_slice();
        if belongs_to_order(&rows[index]) {
            self.ordered.remove(rows, index);
        }
        if is_certifying(&rows[index]) {
            self.certifying.remove(rows, index);
        }
        self.rows[index].state = OutputState::Finished(outcome);
    }

    pub(super) fn has_predecessor(&self, row: &OutputRow<'_, 'id, '_, J>) -> bool {
        row.ordered_target()
            .and_then(|target| self.ordered.first(self.rows.as_slice(), target))
            .is_some_and(|index| self.rows[index].token.serial < row.token.serial)
    }

    pub(super) fn admissible(&self) -> impl Iterator<Item = Token<'id>> + '_ {
        self.rows
            .iter()
            .filter(|row| matches!(row.state, OutputState::Ready) && !self.has_predecessor(row))
            .map(|row| row.token)
    }

    pub(super) fn next(&self, cursor: &mut usize) -> Option<(Token<'id>, OutputProgress)> {
        let start = cursor.checked_rem(self.rows.len())?;
        let mut ready = None;
        for index in (start..self.rows.len()).chain(0..start) {
            let row = &self.rows[index];
            match row.progress() {
                progress @ (OutputProgress::Finished | OutputProgress::Retiring) => {
                    *cursor = index + 1;
                    return Some((row.token, progress));
                }
                OutputProgress::Ready if ready.is_none() && !self.has_predecessor(row) => {
                    ready = Some((index, row.token));
                }
                _ => {}
            }
        }
        let (index, token) = ready?;
        *cursor = index + 1;
        Some((token, OutputProgress::Ready))
    }

    pub(super) fn try_take<E>(
        &mut self,
        token: Token<'_>,
        handoff: impl FnOnce(Option<J>) -> Result<Option<J>, (E, Option<J>)>,
    ) -> Result<Result<OutputFinished<'id, J>, E>, Error> {
        let index = self.rows.position(token)?;
        let row = &mut self.rows[index];
        let OutputState::Finished(outcome) = row.state else {
            return Err(Protocol::NotReady.into());
        };
        let result = match &mut row.attribution {
            OutputAttribution::Local { origin, .. } => {
                handoff(origin.take()).map_err(|(error, retained)| {
                    *origin = retained;
                    error
                })
            }
            _ => handoff(None).map_err(|(error, _)| error),
        };
        let origin = match result {
            Ok(origin) => origin,
            Err(error) => return Ok(Err(error)),
        };
        let last = self.rows.len() - 1;
        if index != last {
            // Terminal rows left the scheduling indices in finish.
            let rows = self.rows.as_slice();
            let moved = &rows[last];
            if belongs_to_order(moved) {
                self.ordered.relocate(rows, last, index);
            }
            if is_certifying(moved) {
                self.certifying.relocate(rows, last, index);
            }
        }
        let row = self.rows.swap_remove(index);
        Ok(Ok(OutputFinished {
            origin,
            neighbour: Some(row.neighbour),
            outcome,
        }))
    }
}

impl<'source, 'id, 'pils, J> Index<usize> for Outputs<'source, 'id, 'pils, J> {
    type Output = OutputRow<'source, 'id, 'pils, J>;

    fn index(&self, index: usize) -> &Self::Output {
        &self.rows[index]
    }
}

impl<J> IndexMut<usize> for Outputs<'_, '_, '_, J> {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.rows[index]
    }
}

/// Dense row positions sorted by immutable (target, token serial). All tokens
/// in one output table are minted by the same Actor instance.
#[derive(Default)]
struct Positions(Vec<usize>);

impl Positions {
    fn first<J>(&self, rows: &[OutputRow<'_, '_, '_, J>], target: &PeerId) -> Option<usize> {
        let at = self
            .0
            .partition_point(|&i| rows[i].local_target() < Some(target));
        let row = *self.0.get(at)?;
        (rows[row].local_target() == Some(target)).then_some(row)
    }

    fn insert<J>(&mut self, rows: &[OutputRow<'_, '_, '_, J>], row: usize) {
        let sought = key(&rows[row]);
        let at = self.0.partition_point(|&i| key(&rows[i]) < sought);
        self.0.insert(at, row);
    }

    fn position<J>(&self, rows: &[OutputRow<'_, '_, '_, J>], row: usize) -> Option<usize> {
        self.0
            .binary_search_by_key(&key(&rows[row]), |&i| key(&rows[i]))
            .ok()
    }

    fn remove<J>(&mut self, rows: &[OutputRow<'_, '_, '_, J>], row: usize) {
        if let Some(at) = self.position(rows, row) {
            self.0.remove(at);
        }
    }

    fn relocate<J>(&mut self, rows: &[OutputRow<'_, '_, '_, J>], from: usize, to: usize) {
        if let Some(at) = self.position(rows, from) {
            self.0[at] = to;
        }
    }
}

fn key<'a, J>(row: &'a OutputRow<'_, '_, '_, J>) -> (Option<&'a PeerId>, u64) {
    (row.local_target(), row.token.serial)
}

fn belongs_to_order<J>(row: &OutputRow<'_, '_, '_, J>) -> bool {
    row.ordered_target().is_some() && row.state.outcome().is_none()
}

fn is_certifying<J>(row: &OutputRow<'_, '_, '_, J>) -> bool {
    matches!(row.state, OutputState::Seal { .. })
}

#[cfg(test)]
#[path = "outputs/completion_tests.rs"]
mod completion_tests;
#[cfg(test)]
#[path = "outputs/order_tests.rs"]
mod order_tests;

#[cfg(test)]
fn load_rows<'source, 'id, 'pils, J, const N: usize>(
    domain: &'id Instance,
    rows: [OutputRow<'source, 'id, 'pils, J>; N],
) -> Result<Outputs<'source, 'id, 'pils, J>, Protocol> {
    let mut table = Outputs::new(domain, N)?;
    for row in rows {
        table.reserve()?;
        if belongs_to_order(&row) {
            table.reserve_ordered()?;
        }
        table.push(row);
    }
    Ok(table)
}

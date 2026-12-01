//! Published paths in destination order. A refused update keeps the exact
//! set of successful Engine mutations available for the next pass.
use super::{PeerId, Protocol};
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};

#[cfg(test)]
mod tests;

pub(crate) struct Ledger<T>(Vec<Option<(PeerId, T)>>);

impl<T> Ledger<T> {
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn validate_limit(limit: usize) -> Result<(), Protocol> {
        validate_array_capacity::<Option<(PeerId, T)>>(limit)
    }

    pub(crate) fn get(&self, peer: &PeerId) -> Option<&T> {
        let index = self
            .0
            .binary_search_by(|row| row.as_ref().map(|(peer, _)| peer).cmp(&Some(peer)))
            .ok()?;
        self.0[index].as_ref().map(|(_, path)| path)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&PeerId, &T)> {
        self.0.iter().flatten().map(|(peer, path)| (peer, path))
    }

    // The destination index emits unique, ascending keys in desired.
    pub(super) fn reconcile<P, C>(
        &mut self,
        desired: &[P],
        key: impl Fn(&P) -> &PeerId,
        limit: usize,
        context: &mut C,
        mut withdraw: impl FnMut(&mut C, &T) -> Result<(), Protocol>,
        mut install: impl FnMut(&mut C, &P, Option<&T>) -> Result<Option<T>, Protocol>,
    ) -> Result<bool, Protocol> {
        let additional = desired.len().saturating_sub(self.0.len());
        try_reserve_bounded(&mut self.0, limit, additional)?;

        // Withdraw before installing, so old paths do not consume space
        // needed by new destinations. Keep the first refusal and stop IO.
        let mut next = 0;
        let mut changed = false;
        let mut refusal = None;
        self.0.retain(|row| {
            let Some((peer, current)) = row else {
                return false;
            };
            if refusal.is_some() {
                return true;
            }
            while desired.get(next).is_some_and(|wanted| key(wanted) < peer) {
                next += 1;
            }
            if desired.get(next).is_some_and(|wanted| key(wanted) == peer) {
                return true;
            }
            match withdraw(context, current) {
                Ok(()) => {
                    changed = true;
                    false
                }
                Err(error) => {
                    refusal = Some(error);
                    true
                }
            }
        });
        if let Some(error) = refusal {
            return Err(error);
        }

        // Existing keys are now a sorted subset of desired. Move survivors
        // right, from the end, to leave holes exactly at new destinations.
        let mut end = self.0.len();
        let mut gaps = desired.len() - end;
        if gaps != 0 {
            self.0.resize_with(desired.len(), || None);
            for (index, wanted) in desired.iter().enumerate().rev() {
                let Some(last) = end.checked_sub(1) else {
                    break;
                };
                if self.0[last]
                    .as_ref()
                    .is_some_and(|(peer, _)| peer == key(wanted))
                {
                    if last != index {
                        self.0.swap(last, index);
                    }
                    end = last;
                }
            }
        }

        let result = self
            .0
            .iter_mut()
            .zip(desired)
            .try_fold(changed, |changed, (row, wanted)| {
                if let Some(path) = install(context, wanted, row.as_ref().map(|(_, path)| path))? {
                    gaps -= usize::from(row.is_none());
                    *row = Some((*key(wanted), path));
                    Ok(true)
                } else {
                    Ok(changed)
                }
            });
        if gaps != 0 {
            self.0.retain(Option::is_some);
        }
        if self.0.is_empty() {
            self.0 = Vec::new();
        }
        result
    }
}

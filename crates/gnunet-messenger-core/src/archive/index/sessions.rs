//! Completed session facts indexed by exact identity and latest generation.

use super::{CommittedGraphPage, Error, Fault, SessionKey, SettledSession};
use alloc::vec::Vec;
use core::hash::{BuildHasher, BuildHasherDefault};
use hashbrown::HashTable;
use rustc_hash::FxHasher;

const HASHER: BuildHasherDefault<FxHasher> = BuildHasherDefault::new();

pub(super) struct Sessions {
    rows: Vec<SettledSession>,
    by_key: HashTable<usize>,
    by_lineage: HashTable<usize>,
}

impl Sessions {
    pub(super) const fn new() -> Self {
        Self {
            rows: Vec::new(),
            by_key: HashTable::new(),
            by_lineage: HashTable::new(),
        }
    }

    pub(super) fn load_page(&mut self, page: &CommittedGraphPage<'_, '_>) -> Result<(), Error> {
        self.rows
            .try_reserve(page.session_count())
            .map_err(|_| Fault::Capacity)?;
        for fact in page.sessions() {
            self.rows.push(fact?);
        }
        Ok(())
    }

    pub(super) fn index_recovery(&mut self) -> Result<(), Error> {
        self.reserve_keys(self.rows.len())?;
        for at in 0..self.rows.len() {
            let key = self.rows[at].key();
            if self.key_position(key).is_some() {
                return Err(Fault::Conflict.into());
            }
            if self.lineage_position(key.lineage()).is_none() {
                self.reserve_lineages(1)?;
            }
            self.index_row(at);
        }
        Ok(())
    }

    pub(super) fn prepare_append(
        &mut self,
        prior: Option<&CommittedGraphPage<'_, '_>>,
        staged: &mut Self,
    ) -> Result<(), Error> {
        let mut carried = 0;
        for &fact in &staged.rows {
            if let Some(existing) = self.get(fact.key()) {
                if existing != fact
                    || prior
                        .map(|page| page.session(fact.key()))
                        .transpose()?
                        .flatten()
                        != Some(fact)
                {
                    return Err(Fault::StaleGeneration.into());
                }
                carried += 1;
            }
        }
        if carried != prior.map_or(0, CommittedGraphPage::session_count) {
            return Err(Fault::StaleGeneration.into());
        }
        staged
            .rows
            .retain(|row| self.key_position(row.key()).is_none());
        // The staged facts came from one page in key order, so reserve
        // exactly one new latest position per previously unseen lineage.
        let new_lineages = staged
            .rows
            .chunk_by(|a, b| a.key().lineage() == b.key().lineage())
            .filter(|rows| self.lineage_position(rows[0].key().lineage()).is_none())
            .count();
        self.rows
            .try_reserve(staged.rows.len())
            .map_err(|_| Fault::Capacity)?;
        self.reserve_keys(staged.rows.len())?;
        self.reserve_lineages(new_lineages)
    }

    pub(super) fn append_prepared(&mut self, mut staged: Self) {
        let start = self.rows.len();
        self.rows.append(&mut staged.rows);
        for at in start..self.rows.len() {
            self.index_row(at);
        }
    }

    pub(super) fn get(&self, key: SessionKey) -> Option<SettledSession> {
        self.key_position(key).map(|at| self.rows[at])
    }

    pub(super) fn latest(&self, lineage: u64) -> Option<SettledSession> {
        self.lineage_position(lineage).map(|at| self.rows[at])
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = SettledSession> + '_ {
        self.rows.iter().copied()
    }

    fn key_position(&self, key: SessionKey) -> Option<usize> {
        self.by_key
            .find(HASHER.hash_one(key), |&at| self.rows[at].key() == key)
            .copied()
    }

    fn lineage_position(&self, lineage: u64) -> Option<usize> {
        self.by_lineage
            .find(HASHER.hash_one(lineage), |&at| {
                self.rows[at].key().lineage() == lineage
            })
            .copied()
    }

    fn reserve_keys(&mut self, additional: usize) -> Result<(), Error> {
        self.by_key
            .try_reserve(additional, |&at| HASHER.hash_one(self.rows[at].key()))
            .map_err(|_| Fault::Capacity.into())
    }

    fn reserve_lineages(&mut self, additional: usize) -> Result<(), Error> {
        self.by_lineage
            .try_reserve(additional, |&at| {
                HASHER.hash_one(self.rows[at].key().lineage())
            })
            .map_err(|_| Fault::Capacity.into())
    }

    fn index_row(&mut self, at: usize) {
        let key = self.rows[at].key();
        self.by_key.insert_unique(HASHER.hash_one(key), at, |&at| {
            HASHER.hash_one(self.rows[at].key())
        });
        let lineage = key.lineage();
        let hash = HASHER.hash_one(lineage);
        if let Some(latest) = self
            .by_lineage
            .find_mut(hash, |&old| self.rows[old].key().lineage() == lineage)
        {
            if self.rows[*latest].key() < key {
                *latest = at;
            }
        } else {
            self.by_lineage.insert_unique(hash, at, |&at| {
                HASHER.hash_one(self.rows[at].key().lineage())
            });
        }
    }
}

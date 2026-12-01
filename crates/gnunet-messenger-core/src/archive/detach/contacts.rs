//! Contact rows owned only by sessions in the projected cut.

use crate::{ContactKey, Error};
use gnunet_types::Error as Fault;

const MAX_SESSIONS: usize = u8::MAX as usize;

pub(super) struct ContactCut {
    keys: [Option<ContactKey>; MAX_SESSIONS],
    len: usize,
}

impl ContactCut {
    pub(super) fn new() -> Self {
        Self {
            keys: [None; MAX_SESSIONS],
            len: 0,
        }
    }

    pub(super) fn add(&mut self, key: ContactKey) -> Result<(), Error> {
        *self.keys.get_mut(self.len).ok_or(Fault::Capacity)? = Some(key);
        self.len += 1;
        Ok(())
    }

    pub(super) fn remove_retained(&mut self, working_owners: impl Iterator<Item = ContactKey>) {
        if self.len == 0 {
            return;
        }
        self.keys[..self.len].sort_unstable();
        let mut unique = 1;
        for index in 1..self.len {
            if self.keys[index] != self.keys[unique - 1] {
                self.keys[unique] = self.keys[index];
                unique += 1;
            }
        }
        let mut retained = [false; MAX_SESSIONS];
        let mut retiring = unique;
        for key in working_owners {
            if let Ok(index) = self.keys[..unique].binary_search(&Some(key))
                && !retained[index]
            {
                retained[index] = true;
                retiring -= 1;
                if retiring == 0 {
                    break;
                }
            }
        }
        let mut len = 0;
        for (index, retained) in retained[..unique].iter().enumerate() {
            if !retained {
                self.keys[len] = self.keys[index];
                len += 1;
            }
        }
        self.len = len;
    }

    pub(super) fn keys(&self) -> &[Option<ContactKey>] {
        &self.keys[..self.len]
    }
}

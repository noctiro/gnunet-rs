use super::{CaseSnapshot, Configuration, Definition, Error, Section};
use crate::diagnostic::{Argument, BorrowedObserver, Level, Site};

/// One ordered configuration key. A removed value leaves the original key slot.
#[derive(Clone, Debug)]
pub struct Entry {
    bytes: Box<[u8]>,
    value_start: Option<usize>,
    pub(super) sources: Vec<Definition>,
}

impl Entry {
    fn new(key: &[u8], value: Option<&[u8]>) -> Result<Self, Error> {
        let mut bytes = Vec::new();
        let size = key
            .len()
            .checked_add(value.map_or(0, <[u8]>::len))
            .ok_or(Error::Capacity)?;
        bytes.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(value.unwrap_or_default());
        Ok(Self {
            bytes: bytes.into_boxed_slice(),
            value_start: value.map(|_| key.len()),
            sources: Vec::new(),
        })
    }

    fn replace_value(&mut self, value: Option<&[u8]>) -> Result<(), Error> {
        let key_len = self.key().len();
        let replacement = value.unwrap_or_default();
        if replacement.len() == self.bytes.len() - key_len {
            self.bytes[key_len..].copy_from_slice(replacement);
            self.value_start = value.map(|_| key_len);
        } else {
            let mut next = Self::new(self.key(), value)?;
            next.sources = std::mem::take(&mut self.sources);
            *self = next;
        }
        Ok(())
    }

    /// First-inserted spelling of this case-insensitive key.
    #[must_use]
    pub fn key(&self) -> &[u8] {
        &self.bytes[..self.value_start.unwrap_or(self.bytes.len())]
    }

    /// Current committed bytes; `None` is a removed-value tombstone.
    #[must_use]
    pub fn value(&self) -> Option<&[u8]> {
        self.value_start.map(|start| &self.bytes[start..])
    }

    /// Every recorded physical definition, highest precedence first.
    #[must_use]
    pub fn definitions(&self) -> &[Definition] {
        &self.sources
    }
}

enum Position {
    Occupied { section: usize, entry: usize },
    MissingKey(usize),
    MissingSection,
}

impl Configuration {
    fn locate(
        &self,
        section: &[u8],
        key: &[u8],
        profile: &CaseSnapshot,
        observer: Option<BorrowedObserver<'_>>,
    ) -> Position {
        let Some(index) = self.section_index(section, profile) else {
            return Position::MissingSection;
        };
        let selected = &self.sections[index];
        if let Some(entry) = selected
            .entries
            .iter()
            .position(|entry| profile.equals(entry.key(), key))
        {
            return Position::Occupied {
                section: index,
                entry,
            };
        }
        if selected.inaccessible {
            self.note_to(
                observer,
                Site::configuration("config.find-entry.inaccessible", b"find_entry", 738),
                Level::WARNING,
                b"Section '%s' is marked as inaccessible, because the configuration file that contains the section can't be read.  Attempts to use option '%s' will fail.\n",
                &[Argument::Bytes(section), Argument::Bytes(key)],
            );
        }
        Position::MissingKey(index)
    }

    /// Lookup with immediate inaccessible-section diagnostics on the supplied
    /// local route, without storing it or changing returned entry ownership.
    #[must_use]
    pub fn entry_observed(
        &self,
        section: &[u8],
        key: &[u8],
        observer: Option<BorrowedObserver<'_>>,
    ) -> Option<&Entry> {
        self.entry_in(section, key, &self.case_context.snapshot(), observer)
    }

    pub(super) fn entry_in(
        &self,
        section: &[u8],
        key: &[u8],
        profile: &CaseSnapshot,
        observer: Option<BorrowedObserver<'_>>,
    ) -> Option<&Entry> {
        match self.locate(section, key, profile, observer) {
            Position::Occupied { section, entry } => Some(&self.sections[section].entries[entry]),
            Position::MissingSection | Position::MissingKey(_) => None,
        }
    }

    pub(super) fn insert_section(
        &mut self,
        name: &[u8],
        entries: Vec<Entry>,
    ) -> Result<usize, Error> {
        if self.sections.len() >= self.limits.max_sections {
            return Err(Error::Capacity);
        }
        self.sections.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.sections.insert(
            0,
            Section {
                name: name.to_vec(),
                entries,
                inaccessible: false,
                secret_file: None,
                secret_origin: None,
                secret_stat: None,
            },
        );
        Ok(0)
    }

    pub(super) fn assign(
        &mut self,
        section: &[u8],
        key: &[u8],
        value: Option<&[u8]>,
        profile: &CaseSnapshot,
        observer: Option<BorrowedObserver<'_>>,
    ) -> Result<&mut Entry, Error> {
        self.limits.check_value(section)?;
        self.limits.check_value(key)?;
        if let Some(value) = value {
            self.limits.check_value(value)?;
        }
        let existing = match self.locate(section, key, profile, observer) {
            Position::Occupied { section, entry } => {
                let target = &mut self.sections[section].entries[entry];
                target.replace_value(value)?;
                return Ok(target);
            }
            Position::MissingKey(index) => Some(index),
            Position::MissingSection => None,
        };
        if self.entry_count >= self.limits.max_entries {
            return Err(Error::Capacity);
        }
        let entry = Entry::new(key, value)?;
        let index = if let Some(index) = existing {
            let entries = &mut self.sections[index].entries;
            entries.try_reserve(1).map_err(|_| Error::Capacity)?;
            entries.insert(0, entry);
            index
        } else {
            self.insert_section(section, vec![entry])?
        };
        self.entry_count += 1;
        Ok(&mut self.sections[index].entries[0])
    }
}

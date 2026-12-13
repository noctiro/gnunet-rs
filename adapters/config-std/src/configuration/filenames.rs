use super::{Configuration, Error};
use std::ops::Range;

struct Filenames<'a> {
    value: &'a [u8],
    cursor: usize,
    scratch: Vec<u8>,
}

struct Filename<'a> {
    encoded: Range<usize>,
    decoded: &'a [u8],
}

impl<'a> Filenames<'a> {
    fn new(value: &'a [u8]) -> Self {
        Self {
            value,
            cursor: 0,
            scratch: Vec::new(),
        }
    }

    fn next(&mut self) -> Option<Filename<'_>> {
        while self.value.get(self.cursor) == Some(&b' ') {
            self.cursor += 1;
        }
        let start = self.cursor;
        if start == self.value.len() {
            return None;
        }
        self.cursor += 1;
        self.scratch.clear();
        let mut chunk = start;
        while self.cursor < self.value.len() && self.value[self.cursor] != b' ' {
            if self.value[self.cursor] == b'\\'
                && matches!(self.value.get(self.cursor + 1), Some(b'\\' | b' '))
            {
                self.scratch
                    .extend_from_slice(&self.value[chunk..self.cursor]);
                self.cursor += 1;
                chunk = self.cursor;
            }
            self.cursor += 1;
        }
        let tail = &self.value[chunk..self.cursor];
        let decoded = if chunk == start {
            tail
        } else {
            self.scratch.extend_from_slice(tail);
            &self.scratch
        };
        Some(Filename {
            encoded: start..self.cursor,
            decoded,
        })
    }
}

fn escape_filename(value: &[u8], output: &mut Vec<u8>) {
    for &byte in value {
        if matches!(byte, b'\\' | b' ') {
            output.push(b'\\');
        }
        output.push(byte);
    }
}

impl Configuration {
    fn filename_list(&self, section: &[u8], key: &[u8]) -> Filenames<'_> {
        Filenames::new(self.get(section, key).unwrap_or_default())
    }

    /// Return official filename-list tokens, unescaping only backslash-space
    /// and backslash-backslash after the first byte of each token, as in C.
    pub fn filenames(&self, section: &[u8], key: &[u8]) -> Vec<Vec<u8>> {
        let mut names = self.filename_list(section, key);
        let mut output = Vec::new();
        while let Some(name) = names.next() {
            output.push(name.decoded.to_vec());
        }
        output
    }

    /// Visit decoded filename tokens until a callback returns false, which maps
    /// to the official SYSERR callback-abort result. Missing values yield zero.
    pub fn iterate_value_filenames(
        &self,
        section: &[u8],
        key: &[u8],
        mut callback: impl FnMut(&[u8]) -> bool,
    ) -> Result<usize, Error> {
        let mut names = self.filename_list(section, key);
        let mut count = 0;
        while let Some(name) = names.next() {
            if !callback(name.decoded) {
                return Err(Error::IterationAborted);
            }
            count += 1;
        }
        Ok(count)
    }

    /// Append an escaped filename only if no existing decoded token equals it.
    pub fn append_filename(
        &mut self,
        section: &[u8],
        key: &[u8],
        filename: &[u8],
    ) -> Result<bool, Error> {
        self.limits.check_value(filename)?;
        let mut names = self.filename_list(section, key);
        while let Some(name) = names.next() {
            if name.decoded == filename {
                return Ok(false);
            }
        }
        let mut value = self.get(section, key).unwrap_or_default().to_vec();
        if !value.is_empty() {
            value.push(b' ');
        }
        escape_filename(filename, &mut value);
        self.set_value(section, key, Some(&value))?;
        Ok(true)
    }

    /// Remove the first encoded filename-list token equal to the escaped name.
    pub fn remove_filename(
        &mut self,
        section: &[u8],
        key: &[u8],
        filename: &[u8],
    ) -> Result<bool, Error> {
        self.limits.check_value(filename)?;
        let Some(value) = self.get(section, key) else {
            return Ok(false);
        };
        let mut escaped = Vec::new();
        escape_filename(filename, &mut escaped);
        let mut names = Filenames::new(value);
        while let Some(name) = names.next() {
            let mut range = name.encoded;
            if value[range.clone()] != escaped {
                continue;
            }
            if range.end < value.len() {
                range.end += 1;
            } else {
                range.start = range.start.saturating_sub(1);
            }
            let mut updated = Vec::with_capacity(value.len() - range.len());
            updated.extend_from_slice(&value[..range.start]);
            updated.extend_from_slice(&value[range.end..]);
            self.set_value(section, key, Some(&updated))?;
            return Ok(true);
        }
        Ok(false)
    }
}

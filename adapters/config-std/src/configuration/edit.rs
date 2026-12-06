//! Apply a section proposal to its selected file without flattening includes.

use super::{Configuration, Error, Load, ProcessEnvironment, path_bytes, text};
use std::{collections::BTreeMap, path::Path};

impl Configuration {
    /// Merge this section's values into an existing configuration file. Only
    /// effective assignments in the main file are replaced; an inherited value
    /// is overridden there, leaving its include and all other sources intact.
    /// The writer checks the original main file bytes before replacement.
    /// Concurrent writers still need external synchronization for exclusion.
    /// Returns false without writing if every proposed value already matches.
    pub fn update_section_in_file(&self, section: &[u8], path: &Path) -> Result<bool, Error> {
        let mut current = self.fresh()?;
        current.enable_diagnostics();
        let path = current.expand_filename(path_bytes(path)?, &ProcessEnvironment)?;
        let mut load = Load::observed(None);
        current.parse_inner(&path, &mut load, None)?;
        let original = current
            .files
            .first_mut()
            .and_then(|file| file.contents.take())
            .ok_or(Error::Missing)?;
        let limit = self
            .limits
            .max_input_bytes
            .min(self.limits.max_expanded_bytes)
            .min(self.limits.max_loaded_bytes - (load.bytes - original.len()));
        let secret = current.files.iter().any(|file| {
            file.restrict_section
                .as_deref()
                .is_some_and(|name| current.case_equals(name, section))
        });
        let profile = current.case_context.snapshot();
        let mut lines = BTreeMap::new();
        let mut append = Vec::new();
        let mut encoded = Vec::new();
        let mut changed = Vec::new();
        for (_, key, value) in self.section_values(section) {
            let entry = current.entry(section, key);
            if entry.and_then(|entry| entry.value()) == Some(value) {
                continue;
            }
            // A secret section belongs to its own protected source; never
            // override it by copying values into the main file.
            if secret {
                return Err(Error::InvalidInput);
            }
            if changed.is_empty() {
                text(&mut encoded, limit, &[b"[", section, b"]"])?;
            }
            text(&mut encoded, limit, &[b"\n"])?;
            let start = encoded.len();
            let quote =
                profile.trim(value) != value || value.starts_with(b"\"") && value.ends_with(b"\"");
            let quotes: &[u8] = if quote { b"\"" } else { b"" };
            text(&mut encoded, limit, &[key, b" = ", quotes, value, quotes])?;
            let range = start..encoded.len();
            if let Some(source) = entry.and_then(|entry| entry.definitions().first())
                && source.filename == path
            {
                lines.insert(source.line, range);
            } else {
                append.push(range);
            }
            changed.push((key, value));
            current.set_value(section, key, Some(value))?;
        }
        if changed.is_empty() {
            return Ok(false);
        }
        if append.len() > self.limits.max_definitions - current.definitions {
            return Err(Error::Capacity);
        }
        // Programmatic values need not have come from the text grammar. Refuse
        // directives, ambiguous names or values that would change on reload.
        let mut checked = Self::new_in(self.limits, self.case_context());
        checked.deserialize(&encoded, None)?;
        if checked.entries().count() != changed.len()
            || changed
                .iter()
                .any(|&(key, value)| checked.get(section, key) != Some(value))
        {
            return Err(Error::InvalidInput);
        }
        let mut output = Vec::new();
        let original_lines = original.split_inclusive(|&byte| byte == b'\n');
        let newline = original_lines
            .clone()
            .next()
            .map(line_ending)
            .filter(|e| !e.is_empty())
            .unwrap_or(b"\n");
        for (i, line) in original_lines.enumerate() {
            if let Some(range) = lines.get(&(i + 1)) {
                text(
                    &mut output,
                    limit,
                    &[&encoded[range.clone()], line_ending(line)],
                )?;
            } else {
                text(&mut output, limit, &[line])?;
            }
        }
        if !append.is_empty() {
            if !output.is_empty() && !output.ends_with(b"\n") {
                text(&mut output, limit, &[newline])?;
            }
            text(&mut output, limit, &[b"[", section, b"]", newline])?;
            for range in append {
                text(&mut output, limit, &[&encoded[range], newline])?;
            }
        }
        current.atomic_write(&path, &output, Some(&original), None)?;
        Ok(true)
    }
}

fn line_ending(line: &[u8]) -> &'static [u8] {
    if line.ends_with(b"\r\n") {
        b"\r\n"
    } else if line.ends_with(b"\n") {
        b"\n"
    } else {
        b""
    }
}

//! Parse the official line grammar and apply assignments in source order.
use super::{
    A, Configuration, Definition, Error, Level, Load, bytes_path, glob, io_error, path_bytes,
};
use crate::diagnostic::{BorrowedObserver, Site};
use std::{
    fs,
    path::{Path, PathBuf},
};

const FUNCTION: &[u8] = b"GNUNET_CONFIGURATION_deserialize";

#[derive(Clone, Copy)]
struct InputLine<'a> {
    source: Option<&'a Path>,
    number: usize,
}

impl InputLine<'_> {
    fn syntax_error(self) -> Error {
        Error::Syntax {
            source: self.source.map(Path::to_path_buf),
            line: self.number,
        }
    }

    fn report_syntax(
        self,
        config: &Configuration,
        observer: Option<BorrowedObserver<'_>>,
        site: Site,
        template: &'static [u8],
        arguments: &[A<'_>],
    ) -> Error {
        config.note_to(observer, site, Level::WARNING, template, arguments);
        self.syntax_error()
    }
}

fn normalize<'a>(raw: &'a [u8], scratch: &'a mut Vec<u8>) -> Result<&'a [u8], Error> {
    if !raw.iter().any(|byte| matches!(byte, b'\t' | b'\r')) {
        return Ok(raw);
    }
    scratch.clear();
    scratch
        .try_reserve_exact(raw.len())
        .map_err(|_| Error::Capacity)?;
    scratch.extend(raw.iter().map(|&byte| match byte {
        b'\t' | b'\r' => b' ',
        byte => byte,
    }));
    Ok(scratch)
}

impl Configuration {
    /// Parse a memory buffer. Includes require a real source filename. Accepted
    /// earlier lines remain applied after a later syntax/include error, as in C.
    pub fn deserialize(&mut self, input: &[u8], source: Option<&Path>) -> Result<(), Error> {
        self.deserialize_observed(input, source, None)
    }
    /// Deserialize using a borrowed local observer. Some overrides persistent
    /// observation for this operation and every nested include/secret file.
    pub fn deserialize_observed(
        &mut self,
        input: &[u8],
        source: Option<&Path>,
        observer: Option<crate::diagnostic::BorrowedObserver<'_>>,
    ) -> Result<(), Error> {
        let mut load = Load::observed(observer);
        self.admit_input(input.len(), &mut load)?;
        self.deserialize_inner(input, source, None, &mut load)
    }
    pub(super) fn admit_input(&self, size: usize, load: &mut Load<'_>) -> Result<(), Error> {
        if size > self.limits.max_input_bytes {
            return Err(Error::Capacity);
        }
        load.bytes = load.bytes.checked_add(size).ok_or(Error::Capacity)?;
        if load.bytes > self.limits.max_loaded_bytes {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    pub(super) fn deserialize_inner(
        &mut self,
        input: &[u8],
        source: Option<&Path>,
        restricted: Option<&[u8]>,
        load: &mut Load<'_>,
    ) -> Result<(), Error> {
        let observer = load.observer;
        let mut section: Option<Vec<u8>> = None;
        let mut normalized = Vec::new();
        for (nr, raw) in input.split(|b| *b == b'\n').enumerate() {
            let location = InputLine {
                source,
                number: nr + 1,
            };
            if raw.contains(&0) {
                self.note_to(
                    observer,
                    Site::configuration("config.deserialize.nul", FUNCTION, 880),
                    Level::WARNING,
                    b"NUL byte in line %u\n",
                    &[A::Unsigned(location.number as u64)],
                );
                return Err(Error::InvalidInput);
            }
            let line = normalize(raw, &mut normalized)?;
            if line.iter().all(|b| *b == b' ') {
                continue;
            }
            let profile = self.case_context.snapshot();
            let value = profile.trim(line);
            if matches!(value.first(), Some(b'#' | b'%')) {
                continue;
            }
            if value.starts_with(b"@") {
                if let Some(section) = restricted {
                    return Err(location.report_syntax(
                        self,
                        observer,
                        Site::configuration("config.deserialize.restricted", FUNCTION, 918),
                        b"Illegal directive in line %u (parsing restricted section %s)\n",
                        &[A::Unsigned(location.number as u64), A::Bytes(section)],
                    ));
                }
                let end = value[1..]
                    .iter()
                    .position(|b| *b == b'@')
                    .map(|n| n + 1)
                    .ok_or_else(|| {
                        location.report_syntax(
                            self,
                            observer,
                            Site::configuration("config.deserialize.bad-directive", FUNCTION, 927),
                            b"Bad directive in line %u\n",
                            &[A::Unsigned(location.number as u64)],
                        )
                    })?;
                let directive = &value[1..end];
                let args = profile.trim(&value[end + 1..]);
                let (pattern, secret) = if profile.equals(directive, b"INLINE-SECRET") {
                    let space = args.iter().position(|b| *b == b' ').ok_or_else(|| {
                        location.report_syntax(
                            self,
                            observer,
                            Site::configuration("config.deserialize.bad-secret", FUNCTION, 983),
                            b"Bad inline-secret directive in line %u\n",
                            &[A::Unsigned(location.number as u64)],
                        )
                    })?;
                    (profile.trim(&args[space + 1..]), Some(&args[..space]))
                } else if profile.equals(directive, b"INLINE")
                    || profile.equals(directive, b"INLINE-MATCHING")
                {
                    (args, None)
                } else {
                    return Err(location.report_syntax(
                        self,
                        observer,
                        Site::configuration("config.deserialize.unknown-directive", FUNCTION, 1006),
                        b"Unknown or malformed directive '%s' in line %u\n",
                        &[A::Bytes(directive), A::Unsigned(location.number as u64)],
                    ));
                };
                let source = source.ok_or_else(|| {
                    self.note_to(
                        observer,
                        Site::configuration("config.inline.no-source", b"handle_inline", 506),
                        Level::DEBUG,
                        b"Refusing to parse inline configurations, not allowed without source filename!\n",
                        &[],
                    );
                    location.syntax_error()
                })?;
                let pattern = bytes_path(pattern)?;
                #[cfg(windows)]
                let pattern = if !pattern.is_absolute()
                    && matches!(
                        pattern.components().next(),
                        Some(std::path::Component::Prefix(_))
                    ) {
                    load.environment
                        .absolute_path(&pattern)
                        .map_err(|error| io_error(&pattern, error))?
                } else {
                    pattern
                };
                let path = if crate::absolute_filename(path_bytes(&pattern)?)? {
                    pattern
                } else {
                    let canonical = fs::canonicalize(source).map_err(|e| {
                        self.report_break(
                            observer,
                            Site::configuration(
                                "config.inline.source-unresolved",
                                b"handle_inline",
                                526,
                            ),
                        );
                        io_error(source, e)
                    })?;
                    canonical.parent().ok_or(Error::InvalidInput)?.join(pattern)
                };
                if let Some(secret) = secret {
                    self.inline_secret(secret, &path, source, location.number, load)?;
                } else if profile.equals(directive, b"INLINE-MATCHING") {
                    self.note_to(
                        observer,
                        Site::configuration("config.inline.glob", b"handle_inline", 547),
                        Level::DEBUG,
                        b"processing config glob '%s'\n",
                        &[A::Bytes(path_bytes(&path)?)],
                    );
                    for path in glob::matching_files(
                        self,
                        observer,
                        &path,
                        self.limits.max_glob_matches,
                        self.limits.max_glob_scan_entries,
                    )? {
                        self.parse_inner(&path, load, None)?;
                    }
                } else {
                    self.parse_inner(&path, load, None)?;
                }
                continue;
            }
            if value.starts_with(b"[") && value.ends_with(b"]") {
                let name = &value[1..value.len() - 1];
                let current = section.get_or_insert_default();
                current.clear();
                current
                    .try_reserve_exact(name.len())
                    .map_err(|_| Error::Capacity)?;
                current.extend_from_slice(name);
                continue;
            }
            let eq = value.iter().position(|b| *b == b'=').ok_or_else(|| {
                location.report_syntax(
                    self,
                    observer,
                    Site::configuration("config.deserialize.syntax", FUNCTION, 1084),
                    b"Syntax error while deserializing in line %u\n",
                    &[A::Unsigned(location.number as u64)],
                )
            })?;
            let section = section.as_deref().ok_or_else(|| {
                location.report_syntax(
                    self,
                    observer,
                    Site::configuration("config.deserialize.no-section", FUNCTION, 1034),
                    b"Syntax error while deserializing in line %u (option without section)\n",
                    &[A::Unsigned(location.number as u64)],
                )
            })?;
            let mut key = &value[..eq];
            while key.len() > 1 && profile.is_space(key[key.len() - 1]) {
                key = &key[..key.len() - 1];
            }
            let mut value = profile.trim(&value[eq + 1..]);
            if value.starts_with(b"\"") && value.ends_with(b"\"") {
                value = if value.len() == 1 {
                    b""
                } else {
                    &value[1..value.len() - 1]
                };
            }
            if self.diagnostics && self.definitions >= self.limits.max_definitions {
                return Err(Error::Capacity);
            }
            let diagnostics = self.diagnostics;
            let entry = self.assign(section, key, Some(value), &profile, observer)?;
            if diagnostics {
                let definition = Definition {
                    value: value.to_vec(),
                    filename: source.map_or_else(|| PathBuf::from("<input>"), Path::to_path_buf),
                    line: location.number,
                };
                entry.sources.insert(0, definition);
                self.definitions += 1;
            }
        }
        Ok(())
    }
}

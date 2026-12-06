use super::Error;
use std::{borrow::Cow, path::PathBuf};
use tokio_postgres::{Config, config::SslMode};

pub(super) struct TlsOptions {
    pub(super) verify_full: bool,
    pub(super) root_cert: Option<PathBuf>,
}

/// Project libpq's server verification options, leaving ordinary options for
/// the driver's parser. Only the final value of each TLS option takes effect.
pub(super) fn parse(input: &str) -> Result<(Config, TlsOptions), Error> {
    let mut projection = Projection::new(input);
    let uri = input
        .strip_prefix("postgresql://")
        .or_else(|| input.strip_prefix("postgres://"));
    let syntax = if let Some(uri) = uri {
        // libpq looks for user info only before the path starts.
        let user_info_end = uri
            .find(['@', '/'])
            .filter(|&index| uri.as_bytes()[index] == b'@');
        let address = user_info_end.map_or(uri, |end| &uri[end + 1..]);
        let query = address.split_once('?').map(|(_, query)| query);
        if let Some(query) = query {
            projection.uri(query)?;
        }
        Syntax::Uri {
            query_start: query.map(|query| input.len() - query.len()),
            has_user_info: user_info_end.is_some(),
        }
    } else {
        if input.contains("sslmode") || input.contains("sslrootcert") {
            projection.keywords()?;
        }
        Syntax::Keyword
    };
    projection.finish(syntax)
}

enum Syntax {
    Keyword,
    Uri {
        query_start: Option<usize>,
        has_user_info: bool,
    },
}

struct Mode<'a> {
    source: &'a str,
    verify_full: bool,
}

struct Projection<'a> {
    input: &'a str,
    copied_until: usize,
    filtered: String,
    mode: Option<Mode<'a>>,
    root_cert: Option<PathBuf>,
}

impl<'a> Projection<'a> {
    const fn new(input: &'a str) -> Self {
        Self {
            input,
            copied_until: 0,
            filtered: String::new(),
            mode: None,
            root_cert: None,
        }
    }

    fn remove(&mut self, start: &'a str, end: &'a str) {
        let from = self.input.len() - start.len();
        self.filtered.push_str(&self.input[self.copied_until..from]);
        self.copied_until = self.input.len() - end.len();
    }

    fn keywords(&mut self) -> Result<(), Error> {
        let mut rest = self.input;
        loop {
            let start = rest.trim_start();
            if start.is_empty() {
                return Ok(());
            }
            let key_end = start
                .find(|c: char| c == '=' || c.is_whitespace())
                .filter(|&end| end != 0)
                .ok_or(Error::ConnectionString)?;
            let (key, after_key) = start.split_at(key_end);
            let value = after_key
                .trim_start()
                .strip_prefix('=')
                .ok_or(Error::ConnectionString)?
                .trim_start();
            let (value, end) = keyword_value(value)?;
            if matches!(key, "sslmode" | "sslrootcert") {
                let source = &start[..start.len() - end.len()];
                self.capture(key, source, decode_keyword(value));
                self.remove(start, end);
            }
            rest = end;
        }
    }

    fn uri(&mut self, mut query: &'a str) -> Result<(), Error> {
        while !query.is_empty() {
            let (source, rest) = query.split_once('&').unwrap_or((query, ""));
            let (key, value) = source.split_once('=').ok_or(Error::ConnectionString)?;
            let key = decode_uri(key)?;
            if matches!(&*key, "sslmode" | "sslrootcert") {
                self.capture(&key, source, decode_uri(value)?);
                self.remove(query, rest);
            }
            query = rest;
        }
        Ok(())
    }

    fn capture(&mut self, key: &str, source: &'a str, value: Cow<'a, str>) {
        if key == "sslmode" {
            self.mode = Some(Mode {
                source,
                verify_full: value == "verify-full",
            });
        } else {
            self.root_cert = (!value.is_empty()).then(|| PathBuf::from(value.into_owned()));
        }
    }

    fn finish(self, syntax: Syntax) -> Result<(Config, TlsOptions), Error> {
        let mut input = if self.copied_until == 0 {
            Cow::Borrowed(self.input)
        } else {
            let mut filtered = self.filtered;
            filtered.push_str(&self.input[self.copied_until..]);
            Cow::Owned(filtered)
        };
        let verify_full = self.mode.as_ref().is_some_and(|mode| mode.verify_full);
        if let Some(mode) = self.mode.filter(|mode| !mode.verify_full) {
            let input = input.to_mut();
            match syntax {
                Syntax::Keyword => input.push(' '),
                Syntax::Uri {
                    query_start: Some(start),
                    ..
                } if input.len() != start && !input.ends_with('&') => {
                    input.push('&');
                }
                Syntax::Uri { .. } => {}
            }
            input.push_str(mode.source);
        }
        if matches!(
            syntax,
            Syntax::Uri {
                has_user_info: false,
                ..
            }
        ) && input.contains('@')
        {
            // The driver would otherwise parse the first bare @ in the body as
            // a credential delimiter. Escaping it retains the original data.
            input = Cow::Owned(input.replace('@', "%40"));
        }
        let mut config = input
            .parse::<Config>()
            .map_err(|_| Error::ConnectionString)?;
        if verify_full {
            config.ssl_mode(SslMode::Require);
        }
        Ok((
            config,
            TlsOptions {
                verify_full,
                root_cert: self.root_cert,
            },
        ))
    }
}

fn keyword_value(input: &str) -> Result<(&str, &str), Error> {
    let body = input.strip_prefix('\'');
    let quoted = body.is_some();
    let body = body.unwrap_or(input);
    let mut chars = body.char_indices();
    while let Some((index, ch)) = chars.next() {
        if ch == '\\' {
            if chars.next().is_none() {
                break;
            }
        } else if quoted && ch == '\'' {
            return Ok((&body[..index], &body[index + 1..]));
        } else if !quoted && ch.is_whitespace() {
            return Ok(body.split_at(index));
        }
    }
    if quoted {
        Err(Error::ConnectionString)
    } else {
        Ok((body, ""))
    }
}

fn decode_keyword(value: &str) -> Cow<'_, str> {
    if !value.contains('\\') {
        return Cow::Borrowed(value);
    }
    let mut decoded = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        decoded.push(if ch == '\\' {
            chars.next().unwrap_or(ch)
        } else {
            ch
        });
    }
    Cow::Owned(decoded)
}

fn decode_uri(value: &str) -> Result<Cow<'_, str>, Error> {
    if !value.contains('%') {
        return Ok(Cow::Borrowed(value));
    }
    let mut rest = value.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let (digits, after) = tail
                .split_first_chunk::<2>()
                .ok_or(Error::ConnectionString)?;
            let digits = str::from_utf8(digits).map_err(|_| Error::ConnectionString)?;
            if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(Error::ConnectionString);
            }
            let byte = u8::from_str_radix(digits, 16).map_err(|_| Error::ConnectionString)?;
            if byte == 0 {
                return Err(Error::ConnectionString);
            }
            decoded.push(byte);
            rest = after;
        } else {
            decoded.push(byte);
            rest = tail;
        }
    }
    String::from_utf8(decoded)
        .map(Cow::Owned)
        .map_err(|_| Error::ConnectionString)
}

#[cfg(test)]
mod tests;

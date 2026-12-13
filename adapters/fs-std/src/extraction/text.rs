//! Text detection and borrowed HTML fields from the original probe prefix.

use memchr::{memchr, memchr_iter, memchr3_iter};

fn starts_with(data: &[u8], marker: &[u8]) -> bool {
    data.get(..marker.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(marker))
}

fn has_html_marker(data: &[u8]) -> bool {
    let Some(first) = memchr(b'<', data) else {
        return false;
    };
    let tail = &data[first..];
    tail.windows(2)
        .enumerate()
        .any(|(at, prefix)| match prefix {
            b"<h" | b"<H" => starts_with(&tail[at..], b"<html"),
            b"<!" => starts_with(&tail[at..], b"<!doctype html"),
            _ => false,
        })
}

pub(super) fn mime(data: &[u8]) -> Option<&'static [u8]> {
    if has_html_marker(data) {
        Some(b"text/html")
    } else if !data.is_empty()
        && std::str::from_utf8(data).is_ok()
        && !data
            .iter()
            .any(|byte| *byte < 32 && !b"\r\n\t".contains(byte))
    {
        Some(b"text/plain")
    } else {
        None
    }
}

fn after_marker<'a>(text: &'a str, marker: &[u8]) -> Option<&'a str> {
    let bytes = text.as_bytes();
    let at = memchr_iter(b'<', bytes).find(|at| starts_with(&bytes[at + 1..], marker))?;
    text.get(at + 1 + marker.len()..)
}

fn tag_boundary(tail: &str) -> bool {
    tail.as_bytes()
        .first()
        .is_some_and(|byte| *byte == b'>' || byte.is_ascii_whitespace())
}

pub(super) fn title(text: &str) -> Option<&str> {
    let tail = after_marker(text, b"title")?;
    if !tag_boundary(tail) {
        return None;
    }
    let (_, body) = tail.split_once('>')?;
    let (value, closing) = body.split_once('<')?;
    starts_with(closing.as_bytes(), b"/title").then_some(value)
}

fn attribute<'a>(mut tag: &'a str, wanted: &str) -> Option<&'a str> {
    let separator = |ch: char| ch.is_ascii_whitespace() || matches!(ch, '=' | '/' | '<' | '>');
    loop {
        tag = tag.trim_start_matches(separator);
        let (name, rest) = tag.split_at(tag.find(separator)?);
        tag = rest.trim_ascii_start();
        let Some(rest) = tag.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_ascii_start();
        let (value, tail) = match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => rest[1..].split_once(quote)?,
            _ => rest.split_at(
                rest.find(|ch: char| ch.is_ascii_whitespace() || ch == '>')
                    .unwrap_or(rest.len()),
            ),
        };
        if name.eq_ignore_ascii_case(wanted) {
            return Some(value);
        }
        tag = tail;
    }
}

fn tag_end(tail: &str) -> Option<usize> {
    let bytes = tail.as_bytes();
    let mut quote = None;
    for at in memchr3_iter(b'\'', b'"', b'>', bytes) {
        match (quote, bytes[at]) {
            (None, b'>') => return Some(at),
            (None, byte) => quote = Some(byte),
            (Some(open), byte) if open == byte => quote = None,
            _ => {}
        }
    }
    None
}

/// Keep the first tag per name, even without content. Offer fields in admission order.
pub(super) fn metadata(mut text: &str) -> impl Iterator<Item = (u32, &str)> {
    let mut fields = [
        ("author", 13, None),
        ("description", 46, None),
        ("keywords", 49, None),
        ("subject", 52, None),
    ];
    while let Some(tail) = after_marker(text, b"meta") {
        text = tail;
        if !tag_boundary(tail) {
            continue;
        }
        let Some(end) = tag_end(tail) else {
            break;
        };
        let tag = &tail[..end];
        text = &tail[end + 1..];
        if let Some(name) = attribute(tag, "name")
            && let Some((_, _, slot)) = fields
                .iter_mut()
                .find(|(key, _, found)| found.is_none() && key.eq_ignore_ascii_case(name))
        {
            *slot = Some(tag);
            if fields.iter().all(|(_, _, found)| found.is_some()) {
                break;
            }
        }
    }
    fields
        .into_iter()
        .filter_map(|(_, kind, tag)| Some((kind, attribute(tag?, "content")?)))
}

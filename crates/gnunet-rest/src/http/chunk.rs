use super::{Limits, field, find_end, token};
use gnunet_types::Error;

#[derive(Debug)]
struct Line {
    start: usize,
    search: usize,
}

impl Line {
    const fn at(start: usize) -> Self {
        Self { start, search: 0 }
    }

    fn end(&mut self, input: &[u8], maximum: usize) -> Result<usize, Error> {
        let tail = input.get(self.start..).ok_or(Error::Truncated)?;
        let span = tail.len().min(maximum.saturating_add(2));
        find_end(&tail[..span], b"\r\n", &mut self.search)
            .map(|end| self.start + end)
            .ok_or(if tail.len() > maximum.saturating_add(1) {
                Error::TooLarge
            } else {
                Error::Truncated
            })
    }
}

#[derive(Debug)]
enum Phase {
    Size(Line),
    Data {
        start: usize,
        end: usize,
    },
    Trailers {
        start: usize,
        line: Line,
        count: usize,
    },
    Complete(usize),
}

/// Walks completed chunks once in a retained prefix. Used by one-shot
/// validation, incremental framing and decoding.
#[derive(Debug)]
pub(super) struct Cursor {
    phase: Phase,
    count: usize,
    bytes: usize,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            phase: Phase::Size(Line::at(0)),
            count: 0,
            bytes: 0,
        }
    }
}

impl Cursor {
    pub(super) fn advance(
        &mut self,
        input: &[u8],
        limits: Limits,
        mut observe: impl FnMut(&[u8]),
    ) -> Result<(usize, usize), Error> {
        loop {
            self.phase = match &mut self.phase {
                Phase::Size(line) => {
                    let count = self.count.checked_add(1).ok_or(Error::Overflow)?;
                    if count > limits.chunks {
                        return Err(Error::TooLarge);
                    }
                    let start = line.end(input, limits.line_bytes)?;
                    let size = size(&input[line.start..start - 2])?;
                    self.count = count;
                    if size == 0 {
                        Phase::Trailers {
                            start,
                            line: Line::at(start),
                            count: 0,
                        }
                    } else {
                        let bytes = self.bytes.checked_add(size).ok_or(Error::Overflow)?;
                        if bytes > limits.body_bytes {
                            return Err(Error::TooLarge);
                        }
                        let end = start.checked_add(size).ok_or(Error::Overflow)?;
                        self.bytes = bytes;
                        Phase::Data { start, end }
                    }
                }
                Phase::Data { start, end } => {
                    let data = input.get(*start..*end).ok_or(Error::Truncated)?;
                    let next = end.checked_add(2).ok_or(Error::Overflow)?;
                    let suffix = input.get(*end..next).ok_or(Error::Truncated)?;
                    if suffix != b"\r\n" {
                        return Err(Error::Malformed);
                    }
                    observe(data);
                    Phase::Size(Line::at(next))
                }
                Phase::Trailers { start, line, count } => {
                    let end = line.end(input, limits.line_bytes)?;
                    if end - *start > limits.header_bytes {
                        return Err(Error::TooLarge);
                    }
                    if end - 2 == line.start {
                        Phase::Complete(end)
                    } else {
                        let count = count.checked_add(1).ok_or(Error::Overflow)?;
                        if count > limits.headers {
                            return Err(Error::TooLarge);
                        }
                        trailer(&input[line.start..end - 2])?;
                        Phase::Trailers {
                            start: *start,
                            line: Line::at(end),
                            count,
                        }
                    }
                }
                Phase::Complete(end) => return Ok((*end, self.bytes)),
            };
        }
    }
}

fn size(line: &[u8]) -> Result<usize, Error> {
    let split = line.iter().position(|b| *b == b';').unwrap_or(line.len());
    let raw = &line[..split];
    if raw.is_empty() {
        return Err(Error::Malformed);
    }
    let mut size = 0usize;
    for b in raw {
        let digit = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(Error::Malformed),
        };
        size = size
            .checked_mul(16)
            .and_then(|n| n.checked_add(usize::from(digit)))
            .ok_or(Error::Overflow)?;
    }
    extensions(&line[split..])?;
    Ok(size)
}

fn trailer(line: &[u8]) -> Result<(), Error> {
    let field = field(line)?;
    if [
        b"content-length".as_slice(),
        b"transfer-encoding",
        b"host",
        b"authorization",
        b"connection",
        b"content-type",
    ]
    .iter()
    .any(|name| field.name.eq_ignore_ascii_case(name))
    {
        return Err(Error::Malformed);
    }
    Ok(())
}

fn extensions(mut b: &[u8]) -> Result<(), Error> {
    while !b.is_empty() {
        if b[0] != b';' {
            return Err(Error::Malformed);
        }
        b = &b[1..];
        let n = b.iter().take_while(|b| token(**b)).count();
        if n == 0 {
            return Err(Error::Malformed);
        }
        b = &b[n..];
        if b.first() != Some(&b'=') {
            continue;
        }
        b = &b[1..];
        if b.first() == Some(&b'"') {
            b = &b[1..];
            loop {
                let c = *b.first().ok_or(Error::Malformed)?;
                b = &b[1..];
                if c == b'"' {
                    break;
                }
                if c == b'\\' {
                    let c = *b.first().ok_or(Error::Malformed)?;
                    b = &b[1..];
                    if c < 0x20 && c != b'\t' {
                        return Err(Error::Malformed);
                    }
                } else if (c < 0x20 && c != b'\t') || c == 0x7f {
                    return Err(Error::Malformed);
                }
            }
        } else {
            let n = b.iter().take_while(|b| token(**b)).count();
            if n == 0 {
                return Err(Error::Malformed);
            }
            b = &b[n..];
        }
    }
    Ok(())
}

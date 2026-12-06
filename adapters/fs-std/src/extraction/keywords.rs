//! Derive GNUnet's optional keyword labels from the publication's metadata.
use super::{Error, Policy, copy, decoded, md};
use gnunet_fs::Keyword;
use unicode_normalization::UnicodeNormalization;

// GNUnet counts valid leading UTF-8 characters. A later malformed sequence
// can prevent normalization without disqualifying the original byte label.
fn eligible(raw: &[u8]) -> bool {
    // Three UTF-8 scalars occupy at most twelve bytes.
    raw[..raw.len().min(12)]
        .utf8_chunks()
        .next()
        .is_some_and(|chunk| chunk.valid().chars().nth(2).is_some())
}

struct Labels {
    terms: Vec<Vec<u8>>,
    policy: Policy,
}

impl Labels {
    fn insert(&mut self, raw: &[u8]) -> Result<(), Error> {
        if raw.len() > self.policy.max_keyword_bytes {
            return Err(Error::Limit);
        }
        if Keyword::new(raw, false).is_err() || self.terms.iter().any(|term| term == raw) {
            return Ok(());
        }
        if self.terms.len() >= self.policy.max_keywords {
            return Err(Error::Limit);
        }
        self.terms.try_reserve(1).map_err(|_| Error::Limit)?;
        self.terms.push(copy(raw)?);
        Ok(())
    }

    fn original_and_normalized(&mut self, raw: &[u8]) -> Result<(), Error> {
        self.insert(raw)?;
        if raw.is_ascii() && !raw.iter().any(u8::is_ascii_uppercase) {
            return Ok(());
        }
        let Ok(value) = str::from_utf8(raw) else {
            return Ok(());
        };
        // Unicode lowercasing can depend on adjacent characters (e.g. final sigma).
        let lower = value.to_lowercase();
        if lower.is_ascii() {
            return self.insert(lower.as_bytes());
        }
        let mut normalized = String::new();
        normalized
            .try_reserve(self.policy.max_keyword_bytes)
            .map_err(|_| Error::Limit)?;
        for ch in lower.nfd() {
            if normalized.len().saturating_add(ch.len_utf8()) > self.policy.max_keyword_bytes {
                return Err(Error::Limit);
            }
            normalized.push(ch);
        }
        self.insert(normalized.as_bytes())
    }

    fn record(&mut self, item: md::Item<'_>) -> Result<(), Error> {
        let Some(raw) = item.text().filter(|raw| eligible(raw)) else {
            return Ok(());
        };
        if item.kind == 1
            && let Some(sep) = item.data.iter().position(|b| *b == b'/')
            && sep > 0
        {
            // C searches the entire record for '/', then formats a bounded C string.
            let family = &raw[..sep.min(raw.len())];
            let len = b"mimetype:"
                .len()
                .checked_add(family.len())
                .ok_or(Error::Limit)?;
            if len > self.policy.max_keyword_bytes {
                return Err(Error::Limit);
            }
            let mut label = Vec::new();
            label.try_reserve_exact(len).map_err(|_| Error::Limit)?;
            label.extend_from_slice(b"mimetype:");
            label.extend_from_slice(family);
            self.insert(&label)?;
        }
        self.original_and_normalized(raw)
    }

    fn filename(&mut self, name: &[u8]) -> Result<(), Error> {
        const SEPARATORS: &[u8] = b"_. /-!?#&+@\"'\\;:,()[]{}$<>|";
        let base = name.rsplit(|&byte| byte == b'/').next().unwrap_or_default();
        for token in base
            .split(|byte| SEPARATORS.contains(byte))
            .filter(|s| eligible(s))
        {
            self.original_and_normalized(token)?;
        }
        // Each opener is paired only with the next closing delimiter, even when nested.
        let mut rest = base;
        while let Some(at) = rest.iter().position(|b| matches!(b, b')' | b']' | b'}')) {
            let (prefix, suffix) = rest.split_at(at);
            let expected = match suffix[0] {
                b')' => b'(',
                b']' => b'[',
                _ => b'{',
            };
            for (i, _) in prefix
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == expected)
            {
                let phrase = &prefix[i + 1..];
                if eligible(phrase) {
                    self.original_and_normalized(phrase)?;
                }
            }
            rest = &suffix[1..];
        }
        Ok(())
    }
}

pub(super) fn terms(wire: &[u8], policy: Policy) -> Result<Vec<Vec<u8>>, Error> {
    let metadata = decoded(wire, policy)?;
    let mut labels = Labels {
        terms: Vec::new(),
        policy,
    };
    for item in metadata.items() {
        labels.record(item)?;
    }
    if let Some(filename) = gnunet_fs::directory::filename(metadata.items()) {
        labels.filename(filename)?;
    }
    Ok(labels.terms)
}

#[cfg(test)]
mod tests;

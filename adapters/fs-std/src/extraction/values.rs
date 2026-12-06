//! One object's logical FS metadata, bounded before transferring or copying data.
use super::{AUTO_PLUGIN, Error, Policy, copy, md};
use std::borrow::Cow;

pub(super) struct Value {
    pub(super) kind: u32,
    pub(super) format: md::Format,
    pub(super) data: Vec<u8>,
    pub(super) plugin: Option<Vec<u8>>,
    pub(super) mime: Option<Vec<u8>>,
}

impl Value {
    pub(super) fn item(&self) -> md::Item<'_> {
        md::Item {
            kind: self.kind,
            format: self.format,
            data: &self.data,
            plugin: self.plugin.as_deref(),
            mime: self.mime.as_deref(),
        }
    }

    pub(super) fn copy(item: md::Item<'_>) -> Result<Self, Error> {
        Record::from(item).into_value()
    }
}

fn bytes(value: Cow<'_, [u8]>) -> Result<Vec<u8>, Error> {
    match value {
        Cow::Borrowed(slice) => copy(slice),
        Cow::Owned(data) => Ok(data),
    }
}

// Builtin readers lend visible text. Match its *complete* terminated value
// without allocating a fresh Vec for duplicate observations.
enum Payload<'a> {
    Framed(Cow<'a, [u8]>),
    Text(&'a [u8]),
}

impl Payload<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Framed(data) => data.len(),
            Self::Text(text) => text.len().saturating_add(1),
        }
    }

    fn matches(&self, stored: &[u8]) -> bool {
        match self {
            Self::Framed(data) => stored == data.as_ref(),
            Self::Text(text) => stored.strip_suffix(&[0]) == Some(*text),
        }
    }

    fn into_bytes(self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Framed(data) => bytes(data),
            Self::Text(text) => {
                let mut out = super::zeros(text.len().checked_add(1).ok_or(Error::Limit)?)?;
                out[..text.len()].copy_from_slice(text);
                Ok(out)
            }
        }
    }
}

pub(super) struct Record<'a> {
    kind: u32,
    format: md::Format,
    data: Payload<'a>,
    plugin: Option<Cow<'a, [u8]>>,
    mime: Option<Cow<'a, [u8]>>,
}

impl<'a> From<md::Item<'a>> for Record<'a> {
    fn from(item: md::Item<'a>) -> Self {
        // Decoded plugin and MIME names follow C string semantics. The data
        // field, including bytes following any embedded NUL, is never trimmed.
        let name = |name: &'a [u8]| {
            let len = name
                .iter()
                .position(|b| *b == 0)
                .map_or(name.len(), |i| i + 1);
            Cow::Borrowed(&name[..len])
        };
        Self {
            kind: item.kind,
            format: item.format,
            data: Payload::Framed(Cow::Borrowed(item.data)),
            plugin: item.plugin.map(name),
            mime: item.mime.map(name),
        }
    }
}

impl From<Value> for Record<'_> {
    fn from(value: Value) -> Self {
        Self {
            kind: value.kind,
            format: value.format,
            data: Payload::Framed(Cow::Owned(value.data)),
            plugin: value.plugin.map(Cow::Owned),
            mime: value.mime.map(Cow::Owned),
        }
    }
}

impl<'a> Record<'a> {
    pub(super) fn original_filename(name: &'a [u8]) -> Self {
        Self {
            kind: md::GNUNET_ORIGINAL_FILENAME,
            format: md::Format::Utf8,
            data: Payload::Text(name),
            plugin: Some(Cow::Borrowed(b"<libgnunetfs>\0")),
            mime: Some(Cow::Borrowed(b"text/plain\0")),
        }
    }

    pub(super) fn text(kind: u32, text: &'a [u8]) -> Option<Self> {
        let text = md::c_prefix(text);
        (!text.is_empty()).then(|| Self {
            kind,
            format: if std::str::from_utf8(text).is_ok() {
                md::Format::Utf8
            } else {
                md::Format::CString
            },
            data: Payload::Text(text),
            plugin: Some(Cow::Borrowed(AUTO_PLUGIN)),
            mime: None,
        })
    }

    fn into_value(self) -> Result<Value, Error> {
        Ok(Value {
            kind: self.kind,
            format: self.format,
            data: self.data.into_bytes()?,
            plugin: self.plugin.map(bytes).transpose()?,
            mime: self.mime.map(bytes).transpose()?,
        })
    }
}

pub(super) struct Values {
    entries: Vec<Value>,
    remaining: usize,
    max_entries: usize,
}

impl Values {
    pub(super) fn new(policy: Policy) -> Result<Self, Error> {
        Ok(Self {
            entries: Vec::new(),
            remaining: policy
                .max_metadata_bytes
                .checked_sub(md::HEADER_BYTES)
                .ok_or(Error::Limit)?,
            max_entries: policy.max_metadata_items,
        })
    }

    pub(super) fn items(&self) -> &[Value] {
        &self.entries
    }

    pub(super) fn capacity(&self, overhead: usize) -> usize {
        if self.entries.len() >= self.max_entries {
            0
        } else {
            self.remaining.saturating_sub(overhead)
        }
    }

    pub(super) fn remaining(&self) -> usize {
        self.remaining
    }

    pub(super) fn insert<'a>(&mut self, entry: impl Into<Record<'a>>) -> Result<(), Error> {
        self.offer(entry)?.map(|_| ()).ok_or(Error::Limit)
    }

    // Optional format observations may be skipped on item or byte exhaustion;
    // required imports use insert. Allocation failures are errors in both paths.
    pub(super) fn offer<'a>(
        &mut self,
        entry: impl Into<Record<'a>>,
    ) -> Result<Option<md::Insert>, Error> {
        let entry = entry.into();
        if let Some(old) = self
            .entries
            .iter_mut()
            .find(|v| v.kind == entry.kind && entry.data.matches(&v.data))
        {
            let mime_enriched = old.mime.is_none() && entry.mime.is_some();
            if old.mime.is_none()
                && let Some(mime) = entry.mime
            {
                let n = mime.len();
                if n > self.remaining {
                    return Ok(None);
                }
                old.mime = Some(bytes(mime)?);
                self.remaining -= n;
            }
            let format = old.format.merge_duplicate(entry.format);
            let format_upgraded = format != old.format;
            old.format = format;
            return Ok(Some(md::Insert::Duplicate {
                mime_enriched,
                format_upgraded,
            }));
        }
        let len = md::ENTRY_BYTES
            .saturating_add(entry.data.len())
            .saturating_add(entry.plugin.as_deref().map_or(0, <[u8]>::len))
            .saturating_add(entry.mime.as_deref().map_or(0, <[u8]>::len));
        if self.entries.len() == self.max_entries || len > self.remaining {
            return Ok(None);
        }
        self.entries.try_reserve(1).map_err(|_| Error::Limit)?;
        let mut value = entry.into_value()?;
        md::normalize_filename_in_place(value.kind, &mut value.data);
        self.entries.push(value);
        self.remaining -= len;
        Ok(Some(md::Insert::Added))
    }

    pub(super) fn remove(&mut self, index: usize) -> Result<(), Error> {
        let len = self.entries[index].item().encoded_len()?;
        self.entries.remove(index);
        self.remaining += len;
        Ok(())
    }
}

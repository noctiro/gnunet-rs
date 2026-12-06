//! Shared bounded descriptor metadata and automatic keyword extraction.
//! No task, publication plan, service endpoint or native scheduler is required.
mod error;
mod formats;
mod inspect;
mod keywords;
mod limits;
mod manual;
mod metadata;
mod pdf_rc4;
mod pdf_recipient;
mod pdf_streams;
mod publish_helper;
mod trim;
mod values;
use crate::{Control, Progress, input_tree::InputDir};
pub use error::Error;
/// Actual optional native provider callback observation.
pub use gnunet_extractor_host::Observation as MetadataObservation;
use gnunet_fs::metadata as md;
use gnunet_native::filesystem::FileReader;
use gnunet_types::AbsoluteTime;
#[cfg(feature = "network")]
pub(crate) use inspect::InspectionInput;
pub use inspect::{
    ExtractedObject, InspectionEvent, InspectionFailure, InspectionReport, inspect_observed,
    inspect_with_metadata,
};
use keywords::terms;
pub use limits::Limits;
pub use manual::{ManualLimits, ManualMetadata, metadata_type_name};
pub use metadata::{
    MetadataSettings, NativeMetadataAuthorization, NativeMetadataConfiguration,
    NativeMetadataLimits,
};
pub use pdf_recipient::{
    PdfCertificateRecipient, PdfKekRecipient, PdfPasswordRecipient, PdfRecipientAuthorization,
    PdfRecipientContent,
};
pub(crate) use pdf_streams::VerifiedSource;
pub use pdf_streams::{PdfExternalName, PdfExternalStreams};
pub use publish_helper::{PublishHelperEvent, scan_publish_helper};
use std::{
    cell::{Cell, RefCell},
    fs::File,
    path::{Path, PathBuf},
};
pub use trim::inspect_trimmed;
#[cfg(feature = "network")]
pub(crate) use trim::inspect_trimmed_bound;
use values::{Record, Value, Values};

/// Explicit extraction and workspace policy. UTC is supplied by the same actual
/// service clock as the caller; this module does not sample an implicit clock.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Enable bounded format extraction and automatic keyword selection (-D=false).
    pub extract: bool,
    /// Publication date of this admitted version; None really disables it (-E is off).
    pub creation_time: Option<AbsoluteTime>,
    /// Built-in probe I/O budget per file. ID3v1 adds one fixed 128-byte read.
    pub max_probe_bytes: usize,
    /// Maximum entries per object during extraction. Directory promotion and
    /// publisher annotations in trimmed output use [`Limits::metadata`].
    pub max_metadata_items: usize,
    /// Maximum serialized official metadata bytes per object.
    pub max_metadata_bytes: usize,
    /// Maximum unique automatic terms per object, including MIME/name terms.
    pub max_keywords: usize,
    /// Maximum decoded bytes in one automatically selected keyword.
    pub max_keyword_bytes: usize,
    /// Owned metadata/DFS storage bound, separate from the bounded reusable
    /// extraction scratch and native provider workspace.
    pub max_retained_bytes: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            extract: true,
            creation_time: None,
            max_probe_bytes: 65536,
            max_metadata_items: 32,
            max_metadata_bytes: 32768,
            max_keywords: 128,
            max_keyword_bytes: 256,
            max_retained_bytes: 64 * 1024 * 1024,
        }
    }
}
impl Policy {
    pub(crate) fn validate(self, limits: Limits) -> Result<(), Error> {
        if self.max_probe_bytes == 0
            || self.max_probe_bytes > 1024 * 1024
            || !(2..=256).contains(&self.max_metadata_items)
            || !(md::HEADER_BYTES..=1024 * 1024).contains(&self.max_metadata_bytes)
            || !(1..=4096).contains(&self.max_keywords)
            || self.max_keyword_bytes == 0
            || self.max_keyword_bytes > limits.max_keyword_bytes
            || self.max_metadata_bytes > limits.metadata.max_coded_bytes
            || self.max_metadata_items > limits.metadata.max_entries
            || !(4096..=512 * 1024 * 1024).contains(&self.max_retained_bytes)
        {
            return Err(Error::Policy);
        }
        Ok(())
    }
}
pub(crate) struct Budget {
    pub(crate) used: usize,
    pub(crate) limit: usize,
}
impl Budget {
    pub(crate) fn replace(&mut self, previous: usize, next: usize) -> Result<(), Error> {
        self.used = self
            .used
            .checked_sub(previous)
            .and_then(|n| n.checked_add(next))
            .filter(|n| *n <= self.limit)
            .ok_or(Error::Limit)?;
        Ok(())
    }
    pub(crate) fn add(&mut self, amount: usize) -> Result<(), Error> {
        self.replace(0, amount)
    }
}
pub(crate) struct Context<C> {
    pub(crate) control: RefCell<C>,
    pub(crate) progress: Cell<Progress>,
    pub(crate) budget: RefCell<Budget>,
}
impl<C: FnMut(Progress) -> Control> Context<C> {
    pub(crate) fn check(&self) -> Result<(), Error> {
        if (self.control.borrow_mut())(self.progress.get()) == Control::Cancel {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    fn read_original(
        &self,
        reader: &FileReader,
        offset: u64,
        output: &mut [u8],
    ) -> Result<(), Error> {
        let mut got = 0;
        while got < output.len() {
            self.check()?;
            let position = offset.checked_add(got as u64).ok_or(Error::Limit)?;
            match reader.read_at(&mut output[got..], position) {
                Ok(0) => return Err(Error::SourceChanged),
                Ok(n) => got += n,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    #[cfg(feature = "network")]
    pub(crate) fn report(&self, progress: Progress) -> Control {
        self.progress.set(progress);
        (self.control.borrow_mut())(progress)
    }
}
pub(crate) fn descriptor_info(file: &File) -> Result<gnunet_native::filesystem::FileInfo, Error> {
    use gnunet_native::filesystem::{EntryInfo, file_info};
    match file_info(file)? {
        EntryInfo::File(info) | EntryInfo::Directory(info) => Ok(info),
        EntryInfo::Other => Err(Error::Binding),
    }
}
pub(crate) fn copy(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())
        .map_err(|_| Error::Limit)?;
    out.extend_from_slice(bytes);
    Ok(out)
}
pub(crate) fn zeros(n: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| Error::Limit)?;
    out.resize(n, 0);
    Ok(out)
}
pub(crate) fn decoded(bytes: &[u8], policy: Policy) -> Result<md::Metadata<'_>, Error> {
    let limits = md::Limits {
        max_coded_bytes: policy.max_metadata_bytes,
        max_plain_bytes: policy.max_metadata_bytes,
        max_entries: policy.max_metadata_items,
    };
    match md::decode_uncompressed(bytes, limits, md::Mode::Strict)? {
        md::Decoded::Present(m) => Ok(m),
        md::Decoded::NullMarker => Err(Error::Binding),
    }
}
fn encode_values(values: &[Value], policy: Policy) -> Result<Vec<u8>, Error> {
    encode_items(values.iter().map(Value::item), policy)
}

fn encode_items<'a>(
    items: impl ExactSizeIterator<Item = md::Item<'a>>,
    policy: Policy,
) -> Result<Vec<u8>, Error> {
    if items.len() > policy.max_metadata_items {
        return Err(Error::Limit);
    }
    let mut refs = Vec::new();
    refs.try_reserve_exact(items.len())
        .map_err(|_| Error::Limit)?;
    let mut body_bytes = 0_usize;
    for item in items {
        body_bytes = body_bytes
            .checked_add(item.encoded_len()?)
            .ok_or(Error::Limit)?;
        refs.push(item);
    }
    let wire_bytes = body_bytes
        .checked_add(md::HEADER_BYTES)
        .filter(|size| *size <= policy.max_metadata_bytes)
        .ok_or(Error::Limit)?;
    let mut order = Vec::new();
    order
        .try_reserve_exact(refs.len())
        .map_err(|_| Error::Limit)?;
    order.resize(refs.len(), 0);
    let mut out = zeros(wire_bytes)?;
    let limits = md::Limits {
        max_coded_bytes: policy.max_metadata_bytes,
        max_plain_bytes: policy.max_metadata_bytes,
        max_entries: policy.max_metadata_items,
    };
    let report = md::write_uncompressed(
        &refs,
        &mut order,
        &mut out,
        limits,
        md::Options {
            max_output_bytes: policy.max_metadata_bytes,
            ..Default::default()
        },
    )?;
    out.truncate(report.wire_bytes);
    Ok(out)
}

const AUTO_PLUGIN: &[u8] = b"<gnunet-rs-auto>\0";
const TEXT_OVERHEAD: usize = md::ENTRY_BYTES + AUTO_PLUGIN.len() + 1;
const ICC_OVERHEAD: usize = md::ENTRY_BYTES + AUTO_PLUGIN.len() + formats::icc::MIME.len();

struct ContentFields<'a> {
    values: &'a mut Values,
    enrich: formats::FieldLimits,
}

impl<'a> ContentFields<'a> {
    fn new(values: &'a mut Values) -> Self {
        let enrich = Self::enrichment(values);
        Self { values, enrich }
    }

    // Builtins can upgrade a provider C string or supply a missing profile MIME
    // even when no free slot remains. Other duplicates cannot change the result.
    fn enrichment(values: &Values) -> formats::FieldLimits {
        let mut limits = formats::FieldLimits { text: 0, icc: 0 };
        for value in values.items() {
            if value.format == md::Format::CString
                && let Some(text) = value.data.strip_suffix(&[0])
                && !text.contains(&0)
                && std::str::from_utf8(text).is_ok()
            {
                limits.text = limits.text.max(text.len());
            }
            if value.kind == formats::icc::KIND && value.mime.is_none() {
                limits.icc = limits.icc.max(value.data.len());
            }
        }
        limits
    }

    fn limits(&self) -> formats::FieldLimits {
        let icc = if self.values.remaining() >= formats::icc::MIME.len() {
            self.enrich.icc
        } else {
            0
        };
        formats::FieldLimits {
            text: self.values.capacity(TEXT_OVERHEAD).max(self.enrich.text),
            icc: self.values.capacity(ICC_OVERHEAD).max(icc),
        }
    }

    fn can_probe(&self) -> bool {
        let limits = self.limits();
        limits.text != 0 || limits.icc >= formats::icc::MIN_BYTES
    }

    fn offer<'r>(&mut self, entry: impl Into<Record<'r>>) -> Result<(), Error> {
        if let Some(
            md::Insert::Duplicate {
                mime_enriched: true,
                ..
            }
            | md::Insert::Duplicate {
                format_upgraded: true,
                ..
            },
        ) = self.values.offer(entry)?
        {
            self.enrich = Self::enrichment(self.values);
        }
        Ok(())
    }

    fn add(&mut self, field: formats::Field<'_>) -> Result<(), Error> {
        match field {
            formats::Field::Text(kind, bytes) => self.text(kind, bytes),
            formats::Field::ColorProfile(profile) => self.offer(md::Item {
                kind: formats::icc::KIND,
                format: md::Format::Binary,
                data: profile.bytes(),
                plugin: Some(AUTO_PLUGIN),
                mime: Some(formats::icc::MIME),
            }),
        }
    }

    fn text(&mut self, kind: u32, text: &[u8]) -> Result<(), Error> {
        if let Some(entry) = Record::text(kind, text) {
            self.offer(entry)?;
        }
        Ok(())
    }
}

enum ProbeEnd {
    Capacity,
    Error(Error),
}

pub(crate) struct Object {
    pub(crate) wire: Vec<u8>,
    pub(crate) provider: Option<gnunet_extractor_host::Observation>,
    // Annotations and generated dates never become automatic search terms.
    pub(crate) query_terms: Option<Vec<Vec<u8>>>,
}

impl Object {
    fn take_keywords(&mut self, policy: Policy) -> Result<Vec<Vec<u8>>, Error> {
        if !policy.extract {
            return Ok(Vec::new());
        }
        match self.query_terms.take() {
            Some(terms) => Ok(terms),
            None => terms(&self.wire, policy),
        }
    }
}

pub(crate) struct Extractor<'a, C> {
    pub(crate) context: &'a Context<C>,
    pub(crate) policy: Policy,
    publication_date: Option<manual::PublicationDate>,
    publication_root_name: Option<Vec<u8>>,
    probe: Vec<u8>,
    pub(crate) provider: Option<gnunet_extractor_host::Provider>,
    formats_enabled: bool,
    pub(crate) content_file_bytes: u64,
    pub(crate) manual: Option<std::sync::Arc<ManualMetadata>>,
    pdf_streams: Option<&'a PdfExternalStreams>,
    pdf_recipient: Option<&'a PdfRecipientAuthorization>,
    verified_source: Option<VerifiedSource>,
}
impl<'a, C: FnMut(Progress) -> Control> Extractor<'a, C> {
    pub(crate) fn new(
        input: &Path,
        policy: Policy,
        limits: Limits,
        context: &'a Context<C>,
        metadata: &'a MetadataSettings,
    ) -> Result<Self, Error> {
        Self::for_output(Some(input), policy, limits, context, metadata)
    }

    fn for_output(
        publication_source: Option<&Path>,
        policy: Policy,
        limits: Limits,
        context: &'a Context<C>,
        metadata: &'a MetadataSettings,
    ) -> Result<Self, Error> {
        let formats_enabled = metadata.format_extraction_enabled();
        let pdf_recipient = if policy.extract && formats_enabled {
            metadata.pdf_recipient()?
        } else {
            None
        };
        let publication_root_name = publication_source
            .map(|input| {
                let basename = input
                    .file_name()
                    .map(crate::input_tree::protocol_name)
                    .transpose()?
                    .unwrap_or_default();
                copy(basename)
            })
            .transpose()?;
        Ok(Self {
            context,
            policy,
            publication_date: policy
                .creation_time
                .map(manual::PublicationDate::new)
                .transpose()?,
            publication_root_name,
            probe: if policy.extract && formats_enabled {
                zeros(policy.max_probe_bytes)?
            } else {
                Vec::new()
            },
            provider: None,
            formats_enabled,
            content_file_bytes: limits.max_file_bytes,
            manual: None,
            pdf_streams: metadata.pdf_streams(),
            pdf_recipient,
            verified_source: None,
        })
    }
    pub(crate) fn extract_one(
        &mut self,
        file: &File,
        relative: &Path,
        directory: bool,
        base: &[u8],
        max_bytes: usize,
    ) -> Result<Object, Error> {
        self.context.check()?;
        let reservation = if self.policy.extract
            && !directory
            && let Some(provider) = &self.provider
        {
            metadata::reserve_output(
                &mut self.context.budget.borrow_mut(),
                provider.limits().output_bytes,
            )?
        } else {
            0
        };
        let result = self.extract_object(file, relative, directory, base, max_bytes, reservation);
        let release = self.context.budget.borrow_mut().replace(reservation, 0);
        match result {
            Ok(wire) => {
                release?;
                Ok(wire)
            }
            Err(error) => Err(error),
        }
    }
    fn extract_object(
        &mut self,
        file: &File,
        relative: &Path,
        directory: bool,
        base: &[u8],
        max_bytes: usize,
        provider_bytes: usize,
    ) -> Result<Object, Error> {
        self.context.check()?;
        let before = descriptor_info(file)?;
        let p = Policy {
            max_metadata_bytes: max_bytes.min(self.policy.max_metadata_bytes),
            ..self.policy
        };
        let mut values = Values::new(p)?;
        if !base.is_empty() {
            for item in decoded(base, p)?.items() {
                if md::is_filename(item.kind) {
                    continue;
                }
                values.insert(item)?;
            }
        }
        if let Some(root_name) = &self.publication_root_name {
            let name = relative
                .file_name()
                .map(crate::input_tree::protocol_name)
                .transpose()?
                .unwrap_or(root_name);
            if !name.is_empty() {
                values.insert(Record::original_filename(name))?;
            }
        }
        if directory {
            values.insert(gnunet_fs::directory::MIME_ITEM)?;
        }
        let mut provider_observation = None;
        if p.extract && self.formats_enabled && !directory {
            if before.bytes > self.content_file_bytes {
                return Err(Error::Limit);
            }
            let pdf_streams = if let Some(streams) = self.pdf_streams {
                streams.for_document(file, before, self.verified_source, || self.context.check())?
            } else {
                None
            };
            let reader = FileReader::from_file(file)?;
            let formats::Probe {
                detection,
                prefix: data,
                scratch,
            } = formats::Probe::read(&mut self.probe, before.bytes, |offset, out| {
                self.context.read_original(&reader, offset, out)
            })?;
            if let Some(provider) = &mut self.provider {
                let extracted =
                    provider.extract_file_with_output_limit(file, provider_bytes, || {
                        self.context.check()
                    })?;
                provider_observation = Some(extracted.metadata.observation());
                // Keep the publication basename installed above independent
                // of filename metadata supplied by the native extractor.
                for item in extracted.metadata.into_items() {
                    self.context.check()?;
                    if md::is_filename(item.kind) {
                        continue;
                    }
                    let format =
                        md::Format::try_from(item.format as u32).map_err(|_| Error::Binding)?;
                    values.insert(Value {
                        kind: item.kind,
                        format,
                        data: item.data,
                        plugin: item.plugin,
                        mime: item.mime,
                    })?;
                }
            }
            self.context.check()?;
            let (format, fallback) = match detection {
                formats::Detection::Structured(format) => (Some(format), None),
                formats::Detection::Binary(mime) => (None, Some(mime)),
                formats::Detection::Unknown => (None, text_mime(data)),
            };
            let mut fields = ContentFields::new(&mut values);
            if let Some(mime) = fallback {
                fields.text(1, mime)?;
            }
            if let Some(format) = format.filter(|_| fields.can_probe()) {
                let pdf_streams = pdf_streams.filter(|_| matches!(format, formats::Format::Pdf));
                let input = formats::Input::new(data, before.bytes, scratch, |offset, output| {
                    self.context
                        .read_original(&reader, offset, output)
                        .map_err(ProbeEnd::Error)
                })
                .with_pdf_authorization(pdf_streams, self.pdf_recipient);
                let limits = fields.limits();
                let result = format.visit(input, limits, &mut |field| {
                    self.context.check().map_err(ProbeEnd::Error)?;
                    fields.add(field).map_err(ProbeEnd::Error)?;
                    if !fields.can_probe() {
                        return Err(ProbeEnd::Capacity);
                    }
                    Ok(())
                });
                if let Err(ProbeEnd::Error(error)) = result {
                    return Err(error);
                }
            } else if fallback == Some(b"text/html")
                && let Ok(text) = std::str::from_utf8(data)
            {
                if let Some(title) = html_title(text) {
                    fields.text(4, title.trim().as_bytes())?;
                }
                for (name, kind) in [
                    ("author", 13),
                    ("description", 46),
                    ("keywords", 49),
                    ("subject", 52),
                ] {
                    if let Some(value) = html_meta(text, name) {
                        fields.text(kind, value.as_bytes())?;
                    }
                }
            }
            if before.bytes >= 128
                && fields.limits().text != 0
                && format
                    .map(formats::Format::mime)
                    .or(fallback)
                    .is_none_or(|m| m == b"audio/mpeg")
            {
                let mut tag = [0u8; 128];
                self.context
                    .read_original(&reader, before.bytes - 128, &mut tag)?;
                if &tag[..3] == b"TAG" {
                    for (range, kind) in [(3..33, 4), (33..63, 130), (63..93, 129)] {
                        let field = &tag[range];
                        let end = field
                            .iter()
                            .rposition(|b| *b != 0 && *b != b' ')
                            .map_or(0, |i| i + 1);
                        if !fields.values.items().iter().any(|entry| entry.kind == kind) {
                            fields.text(kind, &field[..end])?;
                        }
                    }
                }
            }
        }
        self.context.check()?;
        if descriptor_info(file)? != before {
            return Err(Error::SourceChanged);
        }
        self.context.check()?;
        let mut wire = encode_values(values.items(), p)?;
        self.context.check()?;
        let mut query_terms = None;
        let manual = self
            .manual
            .as_deref()
            .filter(|_| relative.as_os_str().is_empty());
        if manual.is_some() || self.publication_date.is_some() {
            if p.extract {
                query_terms = Some(terms(&wire, p)?);
            }
            self.context.check()?;
            wire = manual::annotate(&wire, p, manual, self.publication_date.as_ref())?;
            self.context.check()?;
        }
        if wire.len() > max_bytes {
            return Err(Error::Limit);
        }
        Ok(Object {
            wire,
            provider: provider_observation,
            query_terms,
        })
    }
}
fn ascii_find(data: &[u8], needle: &[u8]) -> Option<usize> {
    data.windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}
fn ascii_contains(data: &[u8], needle: &[u8]) -> bool {
    ascii_find(data, needle).is_some()
}
fn text_mime(data: &[u8]) -> Option<&'static [u8]> {
    if ascii_contains(data, b"<html") || ascii_contains(data, b"<!doctype html") {
        Some(b"text/html")
    } else if !data.is_empty()
        && std::str::from_utf8(data).is_ok()
        && !data.iter().any(|b| *b < 32 && !b"\r\n\t".contains(b))
    {
        Some(b"text/plain")
    } else {
        None
    }
}
fn html_title(text: &str) -> Option<&str> {
    let at = ascii_find(text.as_bytes(), b"<title")?;
    let tail = &text[at + 6..];
    if tail
        .as_bytes()
        .first()
        .is_some_and(|b| *b != b'>' && !b.is_ascii_whitespace())
    {
        return None;
    }
    let start = tail.find('>')? + 1;
    let end = ascii_find(&tail.as_bytes()[start..], b"</title")?;
    let value = &tail[start..start + end];
    (!value.contains('<')).then_some(value)
}
fn attribute<'a>(tag: &'a str, wanted: &str) -> Option<&'a str> {
    let b = tag.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !b"=/<>".contains(&b[i]) {
            i += 1;
        }
        if i == start {
            i += 1;
            continue;
        }
        let name = &tag[start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            continue;
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let quote = b.get(i).copied().filter(|c| *c == b'\'' || *c == b'"');
        if quote.is_some() {
            i += 1;
        }
        let value = i;
        while i < b.len()
            && match quote {
                Some(q) => b[i] != q,
                None => !b[i].is_ascii_whitespace() && b[i] != b'>',
            }
        {
            i += 1;
        }
        if quote.is_some() && i == b.len() {
            return None;
        }
        let result = &tag[value..i];
        if quote.is_some() {
            i += 1;
        }
        if name.eq_ignore_ascii_case(wanted) {
            return Some(result);
        }
    }
    None
}
fn html_meta<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = text;
    while let Some(at) = ascii_find(rest.as_bytes(), b"<meta") {
        rest = &rest[at + 5..];
        if rest
            .as_bytes()
            .first()
            .is_some_and(|b| !b.is_ascii_whitespace() && *b != b'>')
        {
            continue;
        }
        // Find the real closing bracket without ending inside a quoted value.
        let mut quote = None;
        let mut end = None;
        for (i, b) in rest.bytes().enumerate() {
            if let Some(q) = quote {
                if b == q {
                    quote = None;
                }
            } else if b == b'\'' || b == b'"' {
                quote = Some(b);
            } else if b == b'>' {
                end = Some(i);
                break;
            }
        }
        let end = end?;
        let tag = &rest[..end];
        if attribute(tag, "name").is_some_and(|n| n.eq_ignore_ascii_case(name)) {
            return attribute(tag, "content");
        }
        rest = &rest[end + 1..];
    }
    None
}
/// Reconstruct bounded automatic keywords from one actual stable regular-file
/// descriptor and its selected filename. This read-only preparation creates no
/// Task, WAL, metadata file or socket. It uses the same finite Rust extraction
/// policy as automatic publication; it cannot recover every historically chosen
/// custom keyword. The descriptor position is unchanged (reads use read_at).
/// Synchronous filesystem calls remain ordinary non-preemptible OS boundaries.
pub fn file_keywords(
    file: &File,
    filename: &Path,
    policy: Policy,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<Vec<u8>>, Error> {
    file_keywords_with_metadata(file, filename, policy, MetadataSettings::default(), control)
}
/// Same original source/metadata/keyword algorithm with explicitly selected
/// owned provider settings; no network publication is performed here.
pub fn file_keywords_with_metadata(
    file: &File,
    filename: &Path,
    policy: Policy,
    metadata: MetadataSettings,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<Vec<u8>>, Error> {
    file_keywords_inner(file, filename, policy, metadata, None, control)
}

#[cfg(feature = "network")]
pub(crate) fn file_keywords_for_verified_source(
    file: &File,
    filename: &Path,
    metadata: MetadataSettings,
    verified: VerifiedSource,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<Vec<u8>>, Error> {
    file_keywords_inner(
        file,
        filename,
        Policy::default(),
        metadata,
        Some(verified),
        control,
    )
}

fn file_keywords_inner(
    file: &File,
    filename: &Path,
    policy: Policy,
    metadata: MetadataSettings,
    verified: Option<VerifiedSource>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<Vec<u8>>, Error> {
    let mut policy = policy;
    policy.creation_time = None; // Publication annotations do not create search terms.
    policy.extract &= metadata.automatic_keywords_enabled();
    let limits = Limits::default();
    policy.validate(limits)?;
    let settings_bytes = metadata.retained_bytes()?;
    if settings_bytes > policy.max_retained_bytes {
        return Err(Error::Policy);
    }
    let context = Context {
        control: RefCell::new(control),
        progress: Cell::new(Progress::default()),
        budget: RefCell::new(Budget {
            used: settings_bytes,
            limit: policy.max_retained_bytes,
        }),
    };
    context.check()?;
    let mut extractor = Extractor::new(filename, policy, limits, &context, &metadata)?;
    if !file.metadata()?.is_file() {
        return Err(Error::Policy);
    }
    context.check()?;
    let original = descriptor_info(file)?;
    extractor.verified_source = verified;
    extractor.provider = metadata.open(&context, policy, limits.max_file_bytes)?;
    let result = (|| -> Result<Vec<Vec<u8>>, Error> {
        let mut object =
            extractor.extract_one(file, Path::new(""), false, &[], policy.max_metadata_bytes)?;
        context.check()?;
        let result = object.take_keywords(policy)?;
        context.check()?;
        if descriptor_info(file)? != original {
            return Err(Error::SourceChanged);
        }
        Ok(result)
    })();
    metadata::finish(extractor.provider.take(), result)
}

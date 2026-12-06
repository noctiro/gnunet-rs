//! Explicit user metadata, separate from extractor observations and query keys.
//! Canonical English names/IDs from GNU libextractor's complete public table.
use super::{Error, Policy, Values, decoded, encode_values, md};
use std::mem::size_of;

/// The canonical English name of a published GNU libextractor metadata type.
/// Returns `None` for IDs outside the known table.
#[must_use]
pub fn metadata_type_name(kind: u32) -> Option<&'static str> {
    TYPE_NAMES.get(usize::try_from(kind).ok()?).copied()
}

/// Explicit finite user-annotation policy; actual final metadata limits also apply.
#[derive(Clone, Copy, Debug)]
pub struct ManualLimits {
    /// Maximum original -m inputs, including duplicates.
    pub items: usize,
    /// Maximum retained input bytes and canonical serialized metadata bytes.
    pub bytes: usize,
}
impl Default for ManualLimits {
    fn default() -> Self {
        Self {
            items: 32,
            bytes: 32768,
        }
    }
}
struct Entry {
    kind: u32,
    data: Vec<u8>,
}
/// Owned, bounded explicit annotations. No provider/native/clock/file handles.
/// Values are never modified by auto-keyword canonicalization.
#[derive(Default)]
pub struct ManualMetadata {
    limits: ManualLimits,
    inputs: usize,
    plain_bytes: usize,
    entries: Vec<Entry>,
}
impl ManualMetadata {
    /// Create one explicit finite user-metadata owner.
    pub fn new(limits: ManualLimits) -> Result<Self, Error> {
        if limits.items == 0
            || limits.items > 256
            || !(md::HEADER_BYTES..=1048576).contains(&limits.bytes)
        {
            return Err(Error::Limit);
        }
        Ok(Self {
            limits,
            inputs: 0,
            plain_bytes: 0,
            entries: Vec::new(),
        })
    }
    /// Add a UTF-8 TYPE:VALUE argument using canonical GNU libextractor names.
    pub fn push(&mut self, input: &[u8]) -> Result<(), Error> {
        self.push_with_translations(input, |name| Ok(name.as_bytes()))
            .map(|_| ())
    }

    /// Resolve canonical and translated names in descending type order. Returns
    /// the matched type, or `None` when the whole argument was stored as "unknown".
    /// A translation error leaves the input unconsumed.
    pub fn push_with_translations<N: AsRef<[u8]>>(
        &mut self,
        input: &[u8],
        mut translate: impl FnMut(&'static str) -> std::io::Result<N>,
    ) -> Result<Option<u32>, Error> {
        if self.inputs >= self.limits.items || input.len() >= self.limits.bytes {
            return Err(Error::Limit);
        }
        if input.contains(&0) || std::str::from_utf8(input).is_err() {
            return Err(Error::Binding);
        }
        let after_name = |name: &[u8]| input.strip_prefix(name)?.strip_prefix(b":");
        let mut matched = None;
        if input.contains(&b':') {
            for (kind, &name) in TYPE_NAMES.iter().enumerate().rev() {
                let translated = translate(name)?;
                if let Some(value) =
                    after_name(name.as_bytes()).or_else(|| after_name(translated.as_ref()))
                {
                    matched = Some((kind as u32, value));
                    break;
                }
            }
        }
        let resolved_kind = matched.map(|(kind, _)| kind);
        let (kind, value) = matched.unwrap_or((45, input));
        if self
            .entries
            .iter()
            .any(|entry| entry.kind == kind && entry.data.strip_suffix(&[0]) == Some(value))
        {
            self.inputs += 1;
            return Ok(resolved_kind);
        }
        let value_bytes = value.len().checked_add(1).ok_or(Error::Limit)?;
        let plain_bytes = self
            .plain_bytes
            .checked_add(md::ENTRY_BYTES + MANUAL_PLUGIN.len() + MANUAL_MIME.len())
            .and_then(|n| n.checked_add(value_bytes))
            .ok_or(Error::Limit)?;
        if plain_bytes > self.limits.bytes - md::HEADER_BYTES {
            return Err(Error::Limit);
        }
        let mut data = super::zeros(value_bytes)?;
        data[..value.len()].copy_from_slice(value);
        md::normalize_filename_in_place(kind, &mut data);
        self.entries.try_reserve(1).map_err(|_| Error::Limit)?;
        let projected = self
            .retained_bytes()?
            .checked_add(data.capacity())
            .ok_or(Error::Limit)?;
        if projected > self.limits.bytes {
            return Err(Error::Limit);
        }
        self.entries.push(Entry { kind, data });
        self.plain_bytes = plain_bytes;
        self.inputs += 1;
        Ok(resolved_kind)
    }
    /// Entries in the manual container after applying GNUnet insertion semantics.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    /// Whether no explicit entries were selected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Uncompressed metadata body length, excluding the common header.
    #[must_use]
    pub const fn plain_bytes(&self) -> usize {
        self.plain_bytes
    }
    /// Actual owned capacities, including this value's metadata.
    pub fn retained_bytes(&self) -> Result<usize, Error> {
        self.entries.iter().try_fold(
            self.entries
                .capacity()
                .checked_mul(size_of::<Entry>())
                .and_then(|n| n.checked_add(size_of::<Self>()))
                .ok_or(Error::Limit)?,
            |n, entry| n.checked_add(entry.data.capacity()).ok_or(Error::Limit),
        )
    }
    fn items(&self) -> impl ExactSizeIterator<Item = md::Item<'_>> + DoubleEndedIterator {
        self.entries
            .iter()
            .map(|entry| annotation(entry.kind, &entry.data))
    }
    fn merge(&self, values: &mut Values) -> Result<(), Error> {
        for item in self.items() {
            values.insert(item)?;
        }
        Ok(())
    }
    fn policy(&self, mut policy: Policy) -> Policy {
        policy.max_metadata_bytes = policy.max_metadata_bytes.min(self.limits.bytes);
        policy
    }
    /// Serialize this container directly as uncompressed FS v2 metadata.
    pub fn encode(&self, policy: Policy) -> Result<Vec<u8>, Error> {
        super::encode_items(self.items(), self.policy(policy))
    }
    /// Plan the same uncompressed metadata using caller-supplied workspaces.
    pub fn plan<'a>(
        &self,
        order: &'a mut [usize],
        plain: &'a mut [u8],
        policy: Policy,
    ) -> Result<md::Plan<'a>, Error> {
        self.plan_with_codec(
            order,
            plain,
            &mut [],
            &mut md::NoCodec,
            policy,
            md::Compression::Never,
        )
    }
    /// Plan the same annotations with an explicit standard metadata encoding.
    /// Caller workspaces and codec state are reused. Adaptive/Always require a
    /// real codec; a capacity or codec refusal never becomes an uncompressed
    /// success when Always was selected. Existing [`Self::plan`] stays raw.
    pub fn plan_with_codec<'a>(
        &self,
        order: &'a mut [usize],
        plain: &'a mut [u8],
        coded: &'a mut [u8],
        deflater: &mut impl md::Deflater,
        policy: Policy,
        compression: md::Compression,
    ) -> Result<md::Plan<'a>, Error> {
        let mut items = Vec::new();
        items
            .try_reserve_exact(self.entries.len())
            .map_err(|_| Error::Limit)?;
        items.extend(self.items());
        plan_annotations(
            &items,
            order,
            plain,
            coded,
            deflater,
            self.policy(policy),
            compression,
        )
    }

    /// Plan the copied annotation container used by the reference KSK publisher.
    /// Reinsertion starts at the last record for each equal-size group and can
    /// merge filenames that became identical during their original insertion.
    ///
    /// # Errors
    /// Refuses insufficient workspace, allocation, codec, or metadata bounds.
    pub fn plan_keyword_copy<'a>(
        &self,
        order: &'a mut [usize],
        plain: &'a mut [u8],
        coded: &'a mut [u8],
        deflater: &mut impl md::Deflater,
        policy: Policy,
        compression: md::Compression,
    ) -> Result<md::Plan<'a>, Error> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(self.len())
            .map_err(|_| Error::Limit)?;
        slots.resize(self.len(), None);
        let mut copy = md::Set::new(&mut slots);
        // Annotations already have normalized names. Only the borrowed record
        // descriptors are reinserted; no filename copy workspace is needed.
        for item in self.items().rev() {
            copy.insert(item, &mut [])?;
        }
        let mut items = Vec::new();
        items
            .try_reserve_exact(copy.len())
            .map_err(|_| Error::Limit)?;
        items.extend(copy.items());
        plan_annotations(
            &items,
            order,
            plain,
            coded,
            deflater,
            self.policy(policy),
            compression,
        )
    }
}

fn plan_annotations<'a>(
    items: &[md::Item<'_>],
    order: &'a mut [usize],
    plain: &'a mut [u8],
    coded: &'a mut [u8],
    deflater: &mut impl md::Deflater,
    policy: Policy,
    compression: md::Compression,
) -> Result<md::Plan<'a>, Error> {
    Ok(md::plan(
        items,
        order,
        plain,
        coded,
        deflater,
        md::Limits {
            max_coded_bytes: policy.max_metadata_bytes,
            max_plain_bytes: policy.max_metadata_bytes,
            max_entries: policy.max_metadata_items,
        },
        md::Options {
            compression,
            max_output_bytes: policy.max_metadata_bytes,
            ..Default::default()
        },
    )?)
}

/// The formatted date is captured once for the publication, including its wire terminator.
pub(super) struct PublicationDate(Vec<u8>);

impl PublicationDate {
    pub(super) fn new(time: gnunet_types::AbsoluteTime) -> Result<Self, Error> {
        let mut data = gnunet_native::time_text::absolute_time(time)?;
        data.push(0);
        Ok(Self(data))
    }
}

const MANUAL_PLUGIN: &[u8] = b"<gnunet>\0";
const MANUAL_MIME: &[u8] = b"text/plain\0";

fn annotation(kind: u32, data: &[u8]) -> md::Item<'_> {
    md::Item {
        kind,
        data,
        format: md::Format::Utf8,
        plugin: Some(MANUAL_PLUGIN),
        mime: Some(MANUAL_MIME),
    }
}

/// Apply the publisher's annotations after keyword selection, in the same order as gnunet-publish.
pub(super) fn annotate(
    base: &[u8],
    mut policy: Policy,
    manual: Option<&ManualMetadata>,
    date: Option<&PublicationDate>,
) -> Result<Vec<u8>, Error> {
    if let Some(manual) = manual {
        policy.max_metadata_bytes = policy.max_metadata_bytes.min(manual.limits.bytes);
        policy.max_metadata_items = policy.max_metadata_items.min(256);
    }
    let mut values = Values::new(policy)?;
    if !base.is_empty() {
        for item in decoded(base, policy)?.items() {
            values.insert(item)?;
        }
    }
    if let Some(manual) = manual {
        manual.merge(&mut values)?;
    }
    if let Some(date) = date {
        // C deletes the first matching item from its stable, decreasing-size list.
        if let Some((index, _)) = values
            .items()
            .iter()
            .enumerate()
            .filter(|(_, v)| v.kind == 24)
            .min_by_key(|(_, v)| std::cmp::Reverse(v.data.len()))
        {
            values.remove(index)?;
        }
        values.insert(annotation(24, &date.0))?;
    }
    encode_values(values.items(), policy)
}

// Public facts, not a provider load certificate. Complete selected GNU table,
// 0..=293, source SHA ec0204f29235d83346387fb4463d719dc33f4d755ffb4b6ce686874c3990382f.
const TYPE_NAMES: &[&str] = &[
    "reserved",
    "mimetype",
    "embedded filename",
    "comment",
    "title",
    "book title",
    "book edition",
    "book chapter",
    "journal name",
    "journal volume",
    "journal number",
    "page count",
    "page range",
    "author name",
    "author email",
    "author institution",
    "publisher",
    "publisher's address",
    "publishing institution",
    "publication series",
    "publication type",
    "publication year",
    "publication month",
    "publication day",
    "publication date",
    "bibtex eprint",
    "bibtex entry type",
    "language",
    "creation time",
    "URL",
    "URI",
    "international standard recording code",
    "MD4",
    "MD5",
    "SHA-0",
    "SHA-1",
    "RipeMD160",
    "GPS latitude ref",
    "GPS latitude",
    "GPS longitude ref",
    "GPS longitude",
    "city",
    "sublocation",
    "country",
    "country code",
    "unknown",
    "description",
    "copyright",
    "rights",
    "keywords",
    "abstract",
    "summary",
    "subject",
    "creator",
    "format",
    "format version",
    "created by software",
    "unknown date",
    "creation date",
    "modification date",
    "last printed",
    "last saved by",
    "total editing time",
    "editing cycles",
    "modified by software",
    "revision history",
    "embedded file size",
    "file type",
    "creator",
    "package name",
    "package version",
    "section",
    "upload priority",
    "dependencies",
    "conflicting packages",
    "replaced packages",
    "provides",
    "recommendations",
    "suggestions",
    "maintainer",
    "installed size",
    "source",
    "is essential",
    "target architecture",
    "pre-dependency",
    "license",
    "distribution",
    "build host",
    "vendor",
    "target operating system",
    "software version",
    "target platform",
    "resource type",
    "library search path",
    "library dependency",
    "camera make",
    "camera model",
    "exposure",
    "aperture",
    "exposure bias",
    "flash",
    "flash bias",
    "focal length",
    "focal length 35mm",
    "iso speed",
    "exposure mode",
    "metering mode",
    "macro mode",
    "image quality",
    "white balance",
    "orientation",
    "magnification",
    "image dimensions",
    "produced by software",
    "thumbnail",
    "image resolution",
    "source",
    "character set",
    "line count",
    "paragraph count",
    "word count",
    "character count",
    "page orientation",
    "paper size",
    "template",
    "company",
    "manager",
    "revision number",
    "duration",
    "album",
    "artist",
    "genre",
    "track number",
    "disk number",
    "performer",
    "contact",
    "song version",
    "picture",
    "cover picture",
    "contributor picture",
    "event picture",
    "logo",
    "broadcast television system",
    "source device",
    "disclaimer",
    "warning",
    "page order",
    "writer",
    "product version",
    "contributor",
    "movie director",
    "network",
    "show",
    "chapter name",
    "song count",
    "starting song",
    "play counter",
    "conductor",
    "interpretation",
    "composer",
    "beats per minute",
    "encoded by",
    "original title",
    "original artist",
    "original writer",
    "original release year",
    "original performer",
    "lyrics",
    "popularity",
    "licensee",
    "musician credit list",
    "mood",
    "subtitle",
    "display type",
    "full data",
    "rating",
    "organization",
    "ripper",
    "producer",
    "group",
    "original filename",
    "disc count",
    "codec",
    "video codec",
    "audio codec",
    "subtitle codec",
    "container format",
    "bitrate",
    "nominal bitrate",
    "minimum bitrate",
    "maximum bitrate",
    "serial",
    "encoder",
    "encoder version",
    "track gain",
    "track peak",
    "album gain",
    "album peak",
    "reference level",
    "location name",
    "location elevation",
    "location horizontal error",
    "location movement speed",
    "location movement direction",
    "location capture direction",
    "show episode number",
    "show season number",
    "grouping",
    "device manufacturer",
    "device model",
    "audio language",
    "channels",
    "sample rate",
    "audio depth",
    "audio bitrate",
    "maximum audio bitrate",
    "video dimensions",
    "video depth",
    "frame rate",
    "pixel aspect ratio",
    "video bitrate",
    "maximum video bitrate",
    "subtitle language",
    "video language",
    "table of contents",
    "video duration",
    "audio duration",
    "subtitle duration",
    "audio preview",
    "narinfo",
    "nar",
    "authoring operating system",
    "build date",
    "build identifier",
    "toolchain",
    "debug symbol path",
    "import hash",
    "entry point",
    "subsystem",
    "security mitigations",
    "signer",
    "certificate fingerprint",
    "entropy",
    "product name",
    "target path",
    "working directory",
    "command line",
    "owner user name",
    "owner group name",
    "owner user id",
    "owner group id",
    "permissions",
    "last access date",
    "file attributes",
    "volume name",
    "volume serial number",
    "volume size",
    "block size",
    "file system type",
    "parent image",
    "free space",
    "system identifier",
    "data preparer",
    "expiration date",
    "encryption",
    "application identifier",
    "schema version",
    "change counter",
    "journal mode",
    "entry count",
    "uncompressed size",
    "coordinate reference system",
    "bounding box",
    "distance",
    "message identifier",
    "in reply to",
    "recipient",
    "received from",
    "ip address",
    "encoder settings",
    "bitrate mode",
    "color depth",
    "color profile",
    "compatible brands",
    "purchase account",
    "watermark",
    "isbn",
    "permission",
    "mac address",
    "source host",
    "minimum operating system version",
    "full text",
    "subtitle text",
    "last",
];

#[cfg(test)]
mod tests {
    use super::*;
    fn check(value: bool) -> Result<(), Error> {
        value.then_some(()).ok_or(Error::Binding)
    }
    #[test]
    fn standard_names_descend_and_unknown_retains_original_text() -> Result<(), Error> {
        let mut m = ManualMetadata::default();
        m.push(b"creator:A")?;
        m.push(b"source:B")?;
        m.push(b"not-a-known-type:untouched:Value")?;
        check(
            m.entries
                .first()
                .is_some_and(|v| v.kind == 68 && v.data == b"A\0"),
        )?;
        check(
            m.entries
                .get(1)
                .is_some_and(|v| v.kind == 116 && v.data == b"B\0"),
        )?;
        check(
            m.entries
                .get(2)
                .is_some_and(|v| v.kind == 45 && v.data == b"not-a-known-type:untouched:Value\0"),
        )?;
        check(m.push(b"title:bad\0input").is_err())
    }

    #[test]
    fn translated_names_follow_type_order_and_preserve_the_remaining_value() -> Result<(), Error> {
        let mut m = ManualMetadata::default();
        let translate = |name| {
            Ok(match name {
                "description" => b"title".as_slice(),
                "author name" => b"author:nom".as_slice(),
                _ => b"".as_slice(),
            })
        };
        check(m.push_with_translations(b"title:A:B", translate)? == Some(46))?;
        check(m.push_with_translations(b"author:nom:", translate)? == Some(13))?;
        check(m.entries[0].data == b"A:B\0" && m.entries[1].data == b"\0")?;
        check(m.push_with_translations(b"unknown:x", translate)? == Some(45))?;
        check(m.push_with_translations(b"other:x", translate)?.is_none())?;
        check(m.entries[3].kind == 45 && m.entries[3].data == b"other:x\0")
    }

    #[test]
    fn catalog_failure_does_not_consume_annotation_capacity() -> Result<(), Error> {
        let mut m = ManualMetadata::new(ManualLimits {
            items: 1,
            bytes: 1024,
        })?;
        let error = m.push_with_translations(b"title:A", |_| {
            Err::<&[u8], _>(std::io::Error::other("catalog unavailable"))
        });
        check(matches!(error, Err(Error::Io(_))))?;
        m.push(b"title:A")?;
        check(m.len() == 1)
    }
    #[test]
    fn filename_annotations_compare_raw_input_but_merge_stored_values() -> Result<(), Error> {
        let mut manual = ManualMetadata::default();
        manual.push(br"embedded filename:a\b")?;
        manual.push(br"embedded filename:a\b")?;
        manual.push(b"embedded filename:a/b")?;
        let policy = Policy::default();
        let wire = manual.encode(policy)?;
        let raw = decoded(&wire, policy)?;
        check(raw.items().len() == 2 && raw.items().all(|item| item == annotation(2, b"a/b\0")))?;

        let mut order = [0; 2];
        let mut plain = [0; 256];
        let plan = manual.plan(&mut order, &mut plain, policy)?;
        let mut planned = [0; 256];
        let n = plan.write(&mut planned)?;
        check(planned[..n] == wire)?;

        let merged = annotate(&[], policy, Some(&manual), None)?;
        check(
            decoded(&merged, policy)?
                .items()
                .eq([annotation(2, b"a/b\0")]),
        )
    }

    #[test]
    fn actual_standard_plan_preserves_empty_value_and_provenance() -> Result<(), Error> {
        let mut m = ManualMetadata::default();
        m.push(b"title:")?;
        m.push(b"title:")?;
        m.push(b"description:Unicode caf\xc3\xa9")?;
        check(m.len() == 2)?;
        let mut order = [0; 2];
        let mut plain = [0; 1024];
        let policy = Policy {
            max_metadata_bytes: 1024,
            ..Policy::default()
        };
        let p = m.plan(&mut order, &mut plain, policy)?;
        let mut wire = [0; 1024];
        let n = p.write(&mut wire)?;
        let decoded = super::super::decoded(&wire[..n], policy)?;
        check(decoded.items().any(|v| {
            v.kind == 4
                && v.data == b"\0"
                && v.format == md::Format::Utf8
                && v.plugin == Some(b"<gnunet>\0".as_slice())
                && v.mime == Some(b"text/plain\0".as_slice())
        }))?;
        check(
            decoded
                .items()
                .any(|v| v.kind == 46 && v.data == b"Unicode caf\xc3\xa9\0"),
        )
    }
}

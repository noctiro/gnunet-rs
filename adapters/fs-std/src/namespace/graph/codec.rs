//! Checked private graph bytes; official URI/metadata parsing stays authoritative.
use super::{Error, Limits, Record, RecordMetadata};
use crate::record::{self, Reader};
use gnunet_fs::{Uri, metadata};
use gnunet_fs_codec::Inflate;

const VERSION: u16 = 2;
const MAX_BODY: usize = u32::MAX as usize;
type Writer = record::Writer<MAX_BODY>;

impl From<record::Error> for Error {
    fn from(error: record::Error) -> Self {
        match error {
            record::Error::Format => Self::Format,
            record::Error::Limit => Self::Limit,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Span {
    start: u32,
    end: u32,
}
impl Span {
    fn ending_at(end: usize, length: usize) -> Result<Self, Error> {
        let start = end.checked_sub(length).ok_or(Error::Format)?;
        Ok(Self {
            start: u32::try_from(start).map_err(|_| Error::Limit)?,
            end: u32::try_from(end).map_err(|_| Error::Limit)?,
        })
    }

    pub fn get(self, body: &[u8]) -> &[u8] {
        &body[self.start as usize..self.end as usize]
    }
}
impl RecordMetadata<'_> {
    fn len(self) -> usize {
        match self {
            Self::Selected(plan) => plan.report().wire_bytes,
            Self::Encoded(bytes) => bytes.len(),
        }
    }

    fn append(self, output: &mut Writer) -> Result<Span, Error> {
        let length = self.len();
        match self {
            Self::Encoded(bytes) => output.blob(bytes, MAX_BODY)?,
            Self::Selected(plan) => {
                plan.write(output.blob_space(length)?)?;
            }
        }
        Span::ending_at(output.len(), length)
    }
}
#[derive(Clone, Copy)]
pub(super) struct Index {
    pub identifier: Span,
    pub update: Span,
    pub uri: Span,
    pub metadata: Option<Span>,
    pub origin: Option<[u8; 32]>,
}
pub(super) fn encode(record: Record<'_>, limits: Limits) -> Result<(Vec<u8>, Index), Error> {
    encode_origin(record, None, limits)
}
pub(super) fn encode_task(
    record: Record<'_>,
    origin: [u8; 32],
    limits: Limits,
) -> Result<(Vec<u8>, Index), Error> {
    encode_origin(record, Some(origin), limits)
}
fn encode_origin(
    record: Record<'_>,
    origin: Option<[u8; 32]>,
    limits: Limits,
) -> Result<(Vec<u8>, Index), Error> {
    labels(record.identifier, record.update, limits)?;
    if record
        .metadata
        .is_some_and(|bytes| bytes.len() > limits.metadata.max_coded_bytes)
    {
        return Err(Error::Limit);
    }
    let uri_length = record.uri.encoded_len()?;
    if uri_length > limits.max_uri_bytes {
        return Err(Error::Limit);
    }
    let header = 4usize + origin.as_ref().map_or(0, |key| key.len());
    let total = [record.identifier.len(), record.update.len(), uri_length]
        .into_iter()
        .chain(record.metadata.map(RecordMetadata::len))
        .try_fold(header, |size, length| {
            size.checked_add(4)?.checked_add(length)
        })
        .filter(|size| *size <= limits.max_record_bytes)
        .ok_or(Error::Limit)?;
    let mut writer = Writer::with_capacity(total)?;
    writer.u16(VERSION)?;
    writer.u8(u8::from(origin.is_some()))?;
    if let Some(origin) = origin {
        writer.raw(&origin)?;
    }
    writer.blob(record.identifier, limits.max_label_bytes)?;
    let identifier = Span::ending_at(writer.len(), record.identifier.len())?;
    writer.blob(record.update, limits.max_label_bytes)?;
    let update = Span::ending_at(writer.len(), record.update.len())?;
    record.uri.encode(writer.blob_space(uri_length)?)?;
    let uri = Span::ending_at(writer.len(), uri_length)?;
    writer.u8(u8::from(record.metadata.is_some()))?;
    let metadata = record
        .metadata
        .map(|value| value.append(&mut writer))
        .transpose()?;
    let index = Index {
        identifier,
        update,
        uri,
        metadata,
        origin,
    };
    Ok((writer.finish(), index))
}
pub(super) fn decode(body: &[u8]) -> Result<Index, Error> {
    let mut reader = Reader::new(body);
    if reader.u16()? != VERSION {
        return Err(Error::Version);
    }
    let origin = reader.boolean()?.then(|| reader.array()).transpose()?;
    let span = |reader: &mut Reader<'_>| {
        let bytes = reader.blob(MAX_BODY)?;
        Span::ending_at(body.len() - reader.remaining(), bytes.len())
    };
    let identifier = span(&mut reader)?;
    let update = span(&mut reader)?;
    let uri = span(&mut reader)?;
    let metadata = reader.boolean()?.then(|| span(&mut reader)).transpose()?;
    reader.finish()?;
    Ok(Index {
        identifier,
        update,
        uri,
        metadata,
        origin,
    })
}
pub(super) fn validate(
    body: &[u8],
    index: &Index,
    limits: Limits,
    scratch: &mut Vec<u8>,
    inflater: &mut Inflate,
) -> Result<(), Error> {
    if body.len() > limits.max_record_bytes {
        return Err(Error::Limit);
    }
    labels(index.identifier.get(body), index.update.get(body), limits)?;
    let raw = index.uri.get(body);
    if raw.len() > limits.max_uri_bytes {
        return Err(Error::Limit);
    }
    Uri::parse(raw, limits.uri)?;
    if let Some(span) = index.metadata {
        let raw = span.get(body);
        if raw.len() > limits.metadata.max_coded_bytes {
            return Err(Error::Limit);
        }
        let header = raw
            .get(..metadata::HEADER_BYTES)
            .ok_or(metadata::Error::Truncated)?;
        let mut version = [0; 4];
        version.copy_from_slice(&header[..4]);
        let mut plain = [0; 4];
        plain.copy_from_slice(&header[8..12]);
        let needed = if u32::from_be_bytes(version) & metadata::COMPRESSED != 0 {
            u32::from_be_bytes(plain) as usize
        } else {
            0
        };
        if needed > limits.metadata.max_plain_bytes {
            return Err(Error::Limit);
        }
        scratch
            .try_reserve(needed.saturating_sub(scratch.len()))
            .map_err(|_| Error::Limit)?;
        scratch.resize(needed, 0);
        if !matches!(
            metadata::decode(
                raw,
                scratch,
                inflater,
                limits.metadata,
                metadata::Mode::Strict
            )?,
            metadata::Decoded::Present(_)
        ) {
            return Err(Error::Format);
        }
    }
    Ok(())
}
fn labels(identifier: &[u8], update: &[u8], limits: Limits) -> Result<(), Error> {
    if identifier.len() > limits.max_label_bytes || update.len() > limits.max_label_bytes {
        return Err(Error::Limit);
    }
    if identifier.contains(&0) || update.contains(&0) {
        return Err(Error::Format);
    }
    Ok(())
}

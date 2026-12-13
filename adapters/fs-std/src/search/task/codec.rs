//! Strict private search records; large observations borrow the original WAL.
use super::{
    association::{Link, MAX_PATH_BYTES},
    model::{Counts, Event, Manifest, ModelError, Observation, Phase, Query},
};
use crate::record::Reader;
pub(super) use crate::record::copy;
use crate::{
    FileIdentity, durable::store::ManifestBinding, ipc, keyword_list::OwnedKeywords, search,
};
use gnunet_fs::{metadata, ublock};
use gnunet_native::os_bytes;
use gnunet_types::AbsoluteTime;
use std::path::PathBuf;

/// Independent hard local record-body cap, separate from Store policy.
pub const MAX_EVENT_BYTES: usize = 8 * 1024 * 1024;
type Writer = crate::record::Writer<MAX_EVENT_BYTES>;
/// Hard original query input cap, independent of the recorded caller limits.
pub(super) const MAX_QUERY_BYTES: usize = 16_384;
/// Leave room for term headers when an equivalent URI used one-byte separators.
pub(super) const MAX_KEYWORD_LIST_BYTES: usize = 3 * MAX_QUERY_BYTES;
const VERSION: u16 = 2;
const MANIFEST: u16 = 1;
const OBSERVATION: u16 = 2;
const PHASE: u16 = 3;
const LINK: u16 = 4;
const UNLINK: u16 = 5;
// Version, result digest, physical identity, manifest binding, path length.
pub(super) const MIN_LINK_BYTES: usize = 2 + 64 + 32 + size_of::<ManifestBinding>() + 4;
const MAGIC: &[u8; 8] = b"GFSSQ002";

// Version, query index, kind, namespace, lookup key, two times, label length.
const OBSERVATION_PREFIX_BYTES: usize = 2 + 8 + 1 + 32 + 64 + 8 + 8 + 4;

/// The small encoded fields own their bytes; the original label and block remain borrowed.
pub(super) struct ObservationParts<'a> {
    prefix: [u8; OBSERVATION_PREFIX_BYTES],
    label: &'a [u8],
    wire_length: [u8; 4],
    wire: &'a [u8],
}

impl ObservationParts<'_> {
    pub(super) const fn kind(&self) -> u16 {
        OBSERVATION
    }

    pub(super) const fn parts(&self) -> [&[u8]; 4] {
        [&self.prefix, self.label, &self.wire_length, self.wire]
    }
}

/// Prepare the bounded v2 observation without staging another UBLOCK allocation.
pub(super) fn observation_parts(
    observation: Observation<'_>,
) -> Result<ObservationParts<'_>, ModelError> {
    let label_len = u32::try_from(observation.label.len()).map_err(|_| ModelError::Limit)?;
    let wire_len = u32::try_from(observation.wire.len()).map_err(|_| ModelError::Limit)?;
    let wire_length = wire_len.to_be_bytes();
    if OBSERVATION_PREFIX_BYTES
        .checked_add(observation.label.len())
        .and_then(|len| len.checked_add(wire_length.len()))
        .and_then(|len| len.checked_add(observation.wire.len()))
        .is_none_or(|len| len > MAX_EVENT_BYTES)
    {
        return Err(ModelError::Limit);
    }
    let query_id = u64::try_from(observation.query_id).map_err(|_| ModelError::Limit)?;
    let kind = match observation.kind {
        ublock::Kind::Keyword => 0,
        ublock::Kind::Namespace => 1,
    };
    let mut prefix = [0; OBSERVATION_PREFIX_BYTES];
    let mut destination = prefix.as_mut_slice();
    for field in [
        VERSION.to_be_bytes().as_slice(),
        &query_id.to_be_bytes(),
        &[kind],
        observation.namespace,
        observation.lookup_key,
        &observation.expiration.as_micros().to_be_bytes(),
        &observation.observed_at.as_micros().to_be_bytes(),
        &label_len.to_be_bytes(),
    ] {
        let (head, tail) = destination
            .split_at_mut_checked(field.len())
            .ok_or(ModelError::Format)?;
        head.copy_from_slice(field);
        destination = tail;
    }
    Ok(ObservationParts {
        prefix,
        label: observation.label,
        wire_length,
        wire: observation.wire,
    })
}

/// Encode complete checked private bytes. The runtime deadline is omitted.
pub fn encode_event(event: &Event<'_>) -> Result<(u16, Vec<u8>), ModelError> {
    match event {
        Event::Manifest(manifest) => encode_body(MANIFEST, |writer| {
            manifest.validate()?;
            writer.raw(MAGIC)?;
            put_options(writer, manifest.options)?;
            writer.usize(manifest.max_observations)?;
            match &manifest.query {
                Query::Keywords(terms) => {
                    writer.u8(0)?;
                    writer.blob(terms.as_encoded(), MAX_KEYWORD_LIST_BYTES)?;
                }
                Query::Namespace { key, identifier } => {
                    writer.u8(1)?;
                    writer.raw(key)?;
                    writer.blob(identifier, MAX_QUERY_BYTES)?;
                }
            }
            Ok(())
        }),
        Event::Observation(observation) => {
            let observation = observation_parts(*observation)?;
            let mut writer = Writer::new();
            for part in observation.parts() {
                writer.raw(part)?;
            }
            Ok((observation.kind(), writer.finish()))
        }
        Event::Phase { phase, counts } => encode_body(PHASE, |writer| {
            writer.u8(phase_tag(*phase))?;
            for value in [
                counts.observations,
                counts.results,
                counts.visible,
                counts.queries,
            ] {
                writer.usize(value)?;
            }
            Ok(())
        }),
        Event::Link(link) => encode_body(LINK, |writer| {
            writer.raw(&link.result)?;
            writer.raw(link.physical.as_bytes())?;
            writer.raw(&link.manifest.task_id)?;
            writer.raw(&link.manifest.digest)?;
            writer
                .blob(&os_bytes::encode(link.path.as_os_str()), MAX_PATH_BYTES)
                .map_err(ModelError::from)
        }),
        Event::Unlink { result, child } => encode_body(UNLINK, |writer| {
            writer.raw(result)?;
            writer.raw(child).map_err(ModelError::from)
        }),
    }
}

fn encode_body(
    kind: u16,
    write: impl FnOnce(&mut Writer) -> Result<(), ModelError>,
) -> Result<(u16, Vec<u8>), ModelError> {
    let mut writer = Writer::new();
    writer.u16(VERSION)?;
    write(&mut writer)?;
    Ok((kind, writer.finish()))
}
/// Decode one exact bounded record. Observations borrow raw encrypted bodies.
pub fn decode_event(kind: u16, bytes: &[u8]) -> Result<Event<'_>, ModelError> {
    if bytes.len() > MAX_EVENT_BYTES {
        return Err(ModelError::Limit);
    }
    let mut reader = Reader::new(bytes);
    if reader.u16()? != VERSION {
        return Err(ModelError::Version);
    }
    let event = match kind {
        MANIFEST => {
            if reader.raw(MAGIC.len())? != MAGIC {
                return Err(ModelError::Format);
            }
            let options = get_options(&mut reader)?;
            let max_observations = reader.usize()?;
            let query = match reader.u8()? {
                0 => {
                    let limits = Query::keyword_limits(options);
                    Query::Keywords(OwnedKeywords::from_encoded(
                        reader.blob(limits.max_encoded_bytes())?,
                        limits,
                    )?)
                }
                1 => Query::Namespace {
                    key: reader.array()?,
                    identifier: copy(reader.blob(Query::identifier_limit(options))?)?,
                },
                _ => return Err(ModelError::Format),
            };
            let manifest = Manifest {
                query,
                options,
                max_observations,
            };
            manifest.validate()?;
            Event::Manifest(manifest)
        }
        OBSERVATION => {
            let query_id = reader.usize()?;
            let kind = match reader.u8()? {
                0 => ublock::Kind::Keyword,
                1 => ublock::Kind::Namespace,
                _ => return Err(ModelError::Format),
            };
            let namespace = reader.array_ref()?;
            let lookup_key = reader.array_ref()?;
            let expiration = AbsoluteTime::from_micros(reader.u64()?);
            let observed_at = AbsoluteTime::from_micros(reader.u64()?);
            let label = reader.blob(MAX_EVENT_BYTES)?;
            let wire = reader.blob(MAX_EVENT_BYTES)?;
            Event::Observation(Observation {
                query_id,
                kind,
                namespace,
                label,
                lookup_key,
                wire,
                expiration,
                observed_at,
            })
        }
        PHASE => {
            let phase = get_phase(reader.u8()?)?;
            let counts = Counts {
                observations: reader.usize()?,
                results: reader.usize()?,
                visible: reader.usize()?,
                queries: reader.usize()?,
            };
            Event::Phase { phase, counts }
        }
        LINK => {
            let result = reader.array()?;
            let physical =
                FileIdentity::from_bytes(reader.array()?).map_err(|_| ModelError::Format)?;
            let manifest = ManifestBinding {
                task_id: reader.array()?,
                digest: reader.array()?,
            };
            let path = os_bytes::decode_owned(copy(reader.blob(MAX_PATH_BYTES)?)?)
                .map_err(|_| ModelError::Format)?;
            Event::Link(Link::new(result, PathBuf::from(path), physical, manifest)?)
        }
        UNLINK => Event::Unlink {
            result: reader.array()?,
            child: reader.array()?,
        },
        _ => return Err(ModelError::Version),
    };
    reader.finish()?;
    Ok(event)
}
/// Borrow one original observation record. This does not authenticate its bytes.
pub fn observation_view(kind: u16, bytes: &[u8]) -> Result<Observation<'_>, ModelError> {
    match decode_event(kind, bytes)? {
        Event::Observation(observation) => Ok(observation),
        _ => Err(ModelError::Format),
    }
}
fn put_options(writer: &mut Writer, options: search::Options) -> Result<(), ModelError> {
    writer.u32(options.anonymity)?;
    writer.u8(u8::from(options.local_only))?;
    for value in [
        options.limits.queries,
        options.limits.results,
        options.limits.retained_bytes,
        options.limits.metadata_entries,
        options.limits.metadata_bytes,
        options.block.max_wire_bytes,
        options.block.max_label_bytes,
        options.block.uri.max_input_bytes,
        options.block.uri.max_keywords,
        options.block.uri.max_keyword_bytes,
        options.block.uri.max_identifier_bytes,
        options.block.metadata.max_coded_bytes,
        options.block.metadata.max_plain_bytes,
        options.block.metadata.max_entries,
        options.protocol.max_block_bytes,
    ] {
        writer.usize(value)?;
    }
    writer.u8(u8::from(options.protocol.expected_loc_peer.is_some()))?;
    if let Some(peer) = options.protocol.expected_loc_peer {
        writer.raw(&peer)?;
    }
    writer.u8(match options.protocol.seen_replay {
        ipc::SeenReplay::RecentWindow => 0,
        ipc::SeenReplay::Continued => 1,
    })?;
    writer.usize(options.native.frame_bytes)?;
    writer
        .usize(options.native.io_slice_bytes)
        .map_err(ModelError::from)
}
fn get_options(reader: &mut Reader<'_>) -> Result<search::Options, ModelError> {
    let anonymity = reader.u32()?;
    let local_only = reader.boolean()?;
    let limits = search::Limits {
        queries: reader.usize()?,
        results: reader.usize()?,
        retained_bytes: reader.usize()?,
        metadata_entries: reader.usize()?,
        metadata_bytes: reader.usize()?,
    };
    let max_wire_bytes = reader.usize()?;
    let max_label_bytes = reader.usize()?;
    let uri = gnunet_fs::Limits {
        max_input_bytes: reader.usize()?,
        max_keywords: reader.usize()?,
        max_keyword_bytes: reader.usize()?,
        max_identifier_bytes: reader.usize()?,
    };
    let metadata = metadata::Limits {
        max_coded_bytes: reader.usize()?,
        max_plain_bytes: reader.usize()?,
        max_entries: reader.usize()?,
    };
    let max_block_bytes = reader.usize()?;
    let expected_loc_peer = if reader.boolean()? {
        Some(reader.array()?)
    } else {
        None
    };
    let seen_replay = match reader.u8()? {
        0 => ipc::SeenReplay::RecentWindow,
        1 => ipc::SeenReplay::Continued,
        _ => return Err(ModelError::Format),
    };
    let protocol = ipc::ProtocolLimits {
        max_block_bytes,
        expected_loc_peer,
        seen_replay,
    };
    let native = ipc::Limits {
        frame_bytes: reader.usize()?,
        io_slice_bytes: reader.usize()?,
    };
    Ok(search::Options {
        anonymity,
        local_only,
        deadline: AbsoluteTime::from_micros(0),
        limits,
        block: ublock::Limits {
            max_wire_bytes,
            max_label_bytes,
            uri,
            metadata,
        },
        protocol,
        native,
    })
}
fn phase_tag(phase: Phase) -> u8 {
    match phase {
        Phase::Ready => 0,
        Phase::Running => 1,
        Phase::PauseRequested => 2,
        Phase::Paused => 3,
        Phase::CancelRequested => 4,
        Phase::Cancelled => 5,
        Phase::Failed => 6,
    }
}
fn get_phase(tag: u8) -> Result<Phase, ModelError> {
    match tag {
        0 => Ok(Phase::Ready),
        1 => Ok(Phase::Running),
        2 => Ok(Phase::PauseRequested),
        3 => Ok(Phase::Paused),
        4 => Ok(Phase::CancelRequested),
        5 => Ok(Phase::Cancelled),
        6 => Ok(Phase::Failed),
        _ => Err(ModelError::Format),
    }
}

impl From<crate::record::Error> for ModelError {
    fn from(error: crate::record::Error) -> Self {
        match error {
            crate::record::Error::Format => Self::Format,
            crate::record::Error::Limit => Self::Limit,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_parts_preserve_v2_bytes_and_borrow_the_original_payload()
    -> Result<(), ModelError> {
        let namespace = [0x71; 32];
        let lookup_key = [0x83; 64];
        let label = b"\xfflabel";
        let wire = b"\x92\x43\x66";
        let prepared = observation_parts(Observation {
            query_id: 9,
            kind: ublock::Kind::Namespace,
            namespace: &namespace,
            label,
            lookup_key: &lookup_key,
            wire,
            expiration: AbsoluteTime::from_micros(257),
            observed_at: AbsoluteTime::from_micros(42),
        })?;
        let parts = prepared.parts();
        assert!(std::ptr::eq(parts[1], label.as_slice()));
        assert!(std::ptr::eq(parts[3], wire.as_slice()));
        let expected = [
            // Version, query index, namespace kind.
            [0, 2, 0, 0, 0, 0, 0, 0, 0, 9, 1].as_slice(),
            &namespace,
            &lookup_key,
            // Expiration, observation time, and label length.
            &[0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 6],
            label,
            &[0, 0, 0, 3],
            wire,
        ]
        .concat();
        assert_eq!(prepared.kind(), 2);
        assert_eq!(parts.concat(), expected);
        Ok(())
    }
}

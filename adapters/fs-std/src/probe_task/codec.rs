//! Strict private task fields. They never construct a native observation.
use super::*;
use crate::record::{self, Reader, copy};
const MAGIC: &[u8; 8] = b"FSPRB001";
pub(super) const MAX_FRAME: usize =
    gnunet_wire::official::fs::CLIENT_PUT_PREFIX + BLOCK_BYTES + TAG_BYTES;

pub(super) const MAX_URI: usize = 4096;
pub(super) const MAX_DIAGNOSTIC: usize = 4096;
pub(super) const MAX_FRAMES: usize = 8;
pub(super) const TERMINAL_BASE: usize = 512 + MAX_DIAGNOSTIC + MAX_FRAME;
const MAX_RECORD_BYTES: usize = TERMINAL_BASE + MAX_FRAMES * (size_of::<u32>() + MAX_FRAME);
type Writer = record::Writer<MAX_RECORD_BYTES>;

pub(super) struct Terminal {
    pub task: [u8; 32],
    pub manifest: [u8; 64],
    pub observation: Observation,
    pub transport_loss: bool,
    pub diagnostic: Vec<u8>,
    pub last_response: Vec<u8>,
    pub frames: Vec<Vec<u8>>,
}
impl Terminal {
    pub fn native(
        manifest: &Manifest,
        scope: ([u8; 32], [u8; 64]),
        attempt: Attempt,
        result: &Result<probe::Observed, probe::Failure>,
        frames: &[Vec<u8>],
        wanted: Control,
    ) -> Result<Self, Cause> {
        if frames.len() > MAX_FRAMES || frames.iter().any(|frame| frame.len() > MAX_FRAME) {
            return Err(Cause::Format);
        }
        let content = manifest.content()?;
        let (
            kind,
            progress,
            queries_written,
            started,
            last_checked,
            retired,
            loss,
            diagnostic,
            last_response,
            policy,
            actual_content,
            leaf,
        ) = match result {
            Ok(actual) => (
                Kind::Success,
                actual.progress(),
                actual.queries_written(),
                Some(actual.started()),
                Some(actual.finished()),
                actual.retired(),
                false,
                Vec::new(),
                Vec::new(),
                actual.policy(),
                actual.verified().content(),
                actual.leaf(),
            ),
            Err(failure) => {
                let (kind, loss) = classify(failure.cause(), failure.queries_written());
                let diagnostic = diagnostic(failure.cause())?;
                (
                    kind,
                    failure.progress(),
                    failure.queries_written(),
                    failure.started(),
                    failure.last_checked(),
                    failure.retired(),
                    loss,
                    diagnostic,
                    copy(failure.last_response())?,
                    failure.policy(),
                    failure.content(),
                    failure.leaf(),
                )
            }
        };
        let expected = manifest.options.transfer;
        if actual_content != content
            || leaf != attempt.leaf
            || policy.deadline != attempt.deadline
            || policy.target != expected.target
            || policy.anonymity != expected.anonymity
            || policy.local_only != expected.local_only
            || policy.queries_per_connection != expected.queries_per_connection
            || policy.io_slice_bytes != expected.io_slice_bytes
            || policy.limits.max_file_bytes != expected.limits.max_file_bytes
            || policy.limits.max_encoded_bytes != expected.limits.max_encoded_bytes
        {
            return Err(ProtocolError::Conflict.into());
        }
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(frames.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for frame in frames {
            owned.push(copy(frame)?);
        }
        Ok(Self {
            task: scope.0,
            manifest: scope.1,
            observation: Observation {
                attempt,
                kind,
                progress,
                queries_written,
                started,
                last_checked,
                retired,
                wanted,
            },
            transport_loss: loss,
            diagnostic,
            last_response,
            frames: owned,
        })
    }
}
fn classify(error: &network::Error, written: u64) -> (Kind, bool) {
    match error {
        network::Error::Deadline { first_io } => (
            if written > 0 {
                Kind::Inconclusive
            } else {
                Kind::SetupDeadline
            },
            first_io.is_some(),
        ),
        network::Error::Cancelled(_) | network::Error::Local(crate::Error::Cancelled) => {
            (Kind::Cancelled, false)
        }
        network::Error::Protocol(error)
        | network::Error::Local(crate::Error::Protocol(error))
        | network::Error::Client(gnunet_client_host::ConnectError::Protocol(error)) => (
            match error {
                ProtocolError::Authentication => Kind::Authentication,
                ProtocolError::TimeUncertain => Kind::Clock,
                ProtocolError::Capacity | ProtocolError::Overflow | ProtocolError::TooLarge => {
                    Kind::Resource
                }
                ProtocolError::InvalidInput
                | ProtocolError::Unsupported
                | ProtocolError::NotReady => Kind::Setup,
                _ => Kind::Protocol,
            },
            false,
        ),
        network::Error::Client(gnunet_client_host::ConnectError::Configuration(_)) => {
            (Kind::Setup, false)
        }
        network::Error::Client(gnunet_client_host::ConnectError::Io(_))
        | network::Error::Local(crate::Error::Io(_)) => (Kind::Transport, false),
        network::Error::Local(crate::Error::Limit) => (Kind::Resource, false),
        network::Error::Local(crate::Error::Corrupt) => (Kind::Authentication, false),
        network::Error::Local(_) => (Kind::Local, false),
        #[cfg(feature = "network")]
        network::Error::Store(_) => (Kind::Other, false),
    }
}
fn diagnostic(error: &network::Error) -> Result<Vec<u8>, Cause> {
    use std::fmt::Write;
    struct Bounded(String);
    impl std::fmt::Write for Bounded {
        fn write_str(&mut self, value: &str) -> std::fmt::Result {
            let available = MAX_DIAGNOSTIC - self.0.len();
            let mut used = available.min(value.len());
            while !value.is_char_boundary(used) {
                used -= 1;
            }
            self.0.push_str(&value[..used]);
            if used < value.len() {
                Err(std::fmt::Error)
            } else {
                Ok(())
            }
        }
    }
    let mut value = String::new();
    value
        .try_reserve_exact(MAX_DIAGNOSTIC)
        .map_err(|_| ProtocolError::Capacity)?;
    let mut bounded = Bounded(value);
    // Formatting stops at the explicit diagnostic bound; the original complete
    // typed error remains independently in Recorded.result().
    match write!(&mut bounded, "{error}") {
        Ok(()) | Err(_) => {}
    }
    Ok(bounded.0.into_bytes())
}
impl From<record::Error> for Cause {
    fn from(error: record::Error) -> Self {
        match error {
            record::Error::Format => Self::Format,
            record::Error::Limit => Self::Protocol(ProtocolError::Capacity),
        }
    }
}

fn owned_blob(reader: &mut Reader<'_>, limit: usize) -> Result<Vec<u8>, Cause> {
    let bytes = reader.blob(limit).map_err(|_| Cause::Format)?;
    copy(bytes).map_err(Cause::from)
}

fn put_instant(writer: &mut Writer, instant: Option<AbsoluteTime>) -> Result<(), Cause> {
    writer.u8(u8::from(instant.is_some()))?;
    if let Some(instant) = instant {
        writer.u64(instant.as_micros())?;
    }
    Ok(())
}

fn get_instant(reader: &mut Reader<'_>) -> Result<Option<AbsoluteTime>, Cause> {
    if reader.boolean()? {
        Ok(Some(AbsoluteTime::from_micros(reader.u64()?)))
    } else {
        Ok(None)
    }
}

fn put_attempt(writer: &mut Writer, attempt: Attempt) -> Result<(), Cause> {
    writer.u32(attempt.ordinal)?;
    writer.u64(attempt.intent_record)?;
    writer.u64(attempt.leaf)?;
    writer.u64(attempt.admitted.as_micros())?;
    writer.u64(attempt.deadline.as_micros())?;
    Ok(())
}

fn get_attempt(reader: &mut Reader<'_>) -> Result<Attempt, Cause> {
    Ok(Attempt {
        ordinal: reader.u32()?,
        intent_record: reader.u64()?,
        leaf: reader.u64()?,
        admitted: AbsoluteTime::from_micros(reader.u64()?),
        deadline: AbsoluteTime::from_micros(reader.u64()?),
    })
}

pub(super) fn encode_manifest(m: &Manifest) -> Result<Vec<u8>, Cause> {
    let mut w = Writer::new();
    w.raw(MAGIC)?;
    w.blob(&m.uri, MAX_URI)?;
    w.u8(u8::from(m.origin.is_some()))?;
    if let Some(origin) = m.origin {
        w.raw(&origin)?;
    }
    let o = m.options;
    let t = o.transfer;
    w.u64(t.limits.max_file_bytes)?;
    w.u128(t.limits.max_encoded_bytes)?;
    w.u32(t.anonymity)?;
    w.raw(&t.target)?;
    w.u8(u8::from(t.local_only))?;
    w.u32(t.queries_per_connection)?;
    w.u64(u64::try_from(t.io_slice_bytes).map_err(|_| ProtocolError::Overflow)?)?;
    w.u64(o.max_file_bytes)?;
    w.u64(o.max_path_blocks)?;
    w.u128(o.max_encoded_bytes)?;
    w.u32(m.max_attempts)?;
    w.u32(m.max_trials)?;
    w.u64(m.max_history_bytes)?;
    Ok(w.finish())
}
pub(super) fn decode_manifest(raw: &[u8]) -> Result<Manifest, Cause> {
    let mut r = Reader::new(raw);
    if r.raw(MAGIC.len())? != MAGIC {
        return Err(Cause::Format);
    }
    let uri = owned_blob(&mut r, MAX_URI)?;
    let origin = if r.boolean()? { Some(r.array()?) } else { None };
    let transfer = network::DownloadOptions {
        limits: crate::Limits {
            max_file_bytes: r.u64()?,
            max_encoded_bytes: r.u128()?,
        },
        deadline: AbsoluteTime::from_micros(0),
        native_deadline: None,
        anonymity: r.u32()?,
        target: r.array()?,
        local_only: r.boolean()?,
        queries_per_connection: r.u32()?,
        request_parallelism: std::num::NonZeroU32::MIN,
        io_slice_bytes: usize::try_from(r.u64()?).map_err(|_| ProtocolError::Overflow)?,
    };
    let options = probe::Options {
        transfer,
        max_file_bytes: r.u64()?,
        max_path_blocks: r.u64()?,
        max_encoded_bytes: r.u128()?,
    };
    let m = Manifest {
        uri,
        options,
        origin,
        max_attempts: r.u32()?,
        max_trials: r.u32()?,
        max_history_bytes: r.u64()?,
    };
    r.finish()?;
    Ok(m)
}
pub(super) fn encode_attempt(a: Attempt) -> Result<Vec<u8>, Cause> {
    let mut w = Writer::new();
    put_attempt(&mut w, a)?;
    Ok(w.finish())
}
pub(super) fn decode_attempt(raw: &[u8]) -> Result<Attempt, Cause> {
    let mut r = Reader::new(raw);
    let a = get_attempt(&mut r)?;
    r.finish()?;
    Ok(a)
}
pub(super) fn encode_terminal(t: &Terminal) -> Result<Vec<u8>, Cause> {
    let mut w = Writer::new();
    let o = t.observation;
    w.raw(&t.task)?;
    w.raw(&t.manifest)?;
    put_attempt(&mut w, o.attempt)?;
    w.u8(o.kind as u8)?;
    w.u8(u8::from(t.transport_loss))?;
    w.u8(match o.wanted {
        Control::Continue => 0,
        Control::Pause => 1,
        Control::Cancel => 2,
    })?;
    w.u64(o.progress.plaintext_bytes)?;
    w.u64(o.progress.blocks)?;
    w.u128(o.progress.encoded_bytes)?;
    w.u64(o.queries_written)?;
    put_instant(&mut w, o.started)?;
    put_instant(&mut w, o.last_checked)?;
    w.u8(u8::from(o.retired))?;
    w.blob(&t.diagnostic, MAX_DIAGNOSTIC)?;
    w.blob(&t.last_response, MAX_FRAME)?;
    w.u32(u32::try_from(t.frames.len()).map_err(|_| ProtocolError::Overflow)?)?;
    for frame in &t.frames {
        w.blob(frame, MAX_FRAME)?;
    }
    Ok(w.finish())
}
pub(super) fn decode_terminal(raw: &[u8]) -> Result<Terminal, Cause> {
    let mut r = Reader::new(raw);
    let task = r.array()?;
    let manifest = r.array()?;
    let attempt = get_attempt(&mut r)?;
    let kind = match r.u8()? {
        0 => Kind::Success,
        1 => Kind::Inconclusive,
        2 => Kind::SetupDeadline,
        3 => Kind::Cancelled,
        4 => Kind::Authentication,
        5 => Kind::Protocol,
        6 => Kind::Clock,
        7 => Kind::Resource,
        8 => Kind::Transport,
        9 => Kind::Setup,
        10 => Kind::Local,
        11 => Kind::Other,
        _ => return Err(Cause::Format),
    };
    let transport_loss = r.boolean()?;
    let wanted = match r.u8()? {
        0 => Control::Continue,
        1 => Control::Pause,
        2 => Control::Cancel,
        _ => return Err(Cause::Format),
    };
    let progress = Progress {
        plaintext_bytes: r.u64()?,
        blocks: r.u64()?,
        encoded_bytes: r.u128()?,
    };
    let queries_written = r.u64()?;
    let started = get_instant(&mut r)?;
    let last_checked = get_instant(&mut r)?;
    let retired = r.boolean()?;
    let diagnostic = owned_blob(&mut r, MAX_DIAGNOSTIC)?;
    let last_response = owned_blob(&mut r, MAX_FRAME)?;
    let count = r.u32()? as usize;
    if count > MAX_FRAMES {
        return Err(Cause::Format);
    }
    let mut frames = Vec::new();
    frames
        .try_reserve_exact(count)
        .map_err(|_| ProtocolError::Capacity)?;
    for _ in 0..count {
        frames.push(owned_blob(&mut r, MAX_FRAME)?);
    }
    r.finish()?;
    Ok(Terminal {
        task,
        manifest,
        observation: Observation {
            attempt,
            kind,
            progress,
            queries_written,
            started,
            last_checked,
            retired,
            wanted,
        },
        transport_loss,
        diagnostic,
        last_response,
        frames,
    })
}

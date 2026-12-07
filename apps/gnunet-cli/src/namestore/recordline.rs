//! Bounded standard record-line IO over the actual original native clients.
use super::{
    DirectEndpoints, KEY_BYTES, Result, bytes,
    record_text::{LINE_BYTES, LineRenderer, ValueParser, storage},
    row, text,
};
use crate::control::Control;
use gnunet::{
    clients::{identity, namestore as ns},
    gnsrecord::{self, RecordData, RecordFlags, RecordType},
    gnsrecord_text::{
        Profile,
        recordline::{self, Line},
    },
    wire::MAX_MESSAGE_SIZE,
};
use serde_json::json;
use std::{
    error::Error,
    ffi::{OsStr, OsString},
    fmt,
    fs::File,
    io::{self, Read, Write},
    num::NonZeroUsize,
    path::PathBuf,
    time::Duration,
};
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};
mod batch;
use batch::{Batch, Sender};

const RECORDS: usize = MAX_MESSAGE_SIZE / gnsrecord::RECORD_HEADER_LEN;
// Keep each frame within the native service's default admission limit.
const MAX_BATCH_SETS: usize = 256;
struct Settings {
    input: Option<PathBuf>,
    ego: Option<Vec<u8>>,
    timeout: Duration,
    bytes: usize,
    records: u64,
    records_per_set: usize,
    filter: u16,
    sets: u64,
    batch_sets: NonZeroUsize,
    egos: usize,
    profile: Profile,
}
impl Settings {
    fn configured_input(batch_sets: NonZeroUsize) -> Self {
        Self {
            input: None,
            ego: None,
            timeout: Duration::from_secs(30),
            bytes: 16 * 1024 * 1024,
            records: 65536,
            records_per_set: RECORDS,
            filter: 0,
            sets: 65536,
            batch_sets,
            egos: 128,
            profile: Profile::NATIVE_255,
        }
    }

    fn read(args: &[OsString], import: bool) -> Result<(Self, DirectEndpoints)> {
        let socket = PathBuf::from(args.first().ok_or("missing NAMESTORE UNIXPATH")?);
        let (mut identity, mut input, mut ego) = (None, None, None);
        let (mut timeout, mut maximum, mut records, mut sets, mut egos) = (
            30000u64,
            16 * 1024 * 1024usize,
            65536u64,
            65536u64,
            128usize,
        );
        let mut records_per_set = RECORDS;
        let mut filter = 0;
        let mut profile = Profile::NATIVE_255;
        let mut at = 1;
        while at < args.len() {
            let option = text(&args[at])?;
            let value = args.get(at + 1).ok_or("missing record-line option value")?;
            match option {
                "--identity-socket" => identity = Some(PathBuf::from(value)),
                "--input" if import => {
                    input = (value != OsStr::new("-")).then(|| PathBuf::from(value))
                }
                "--ego" if !import => ego = Some(bytes(value, 255, "ego name")?),
                "--timeout-ms" => timeout = text(value)?.parse()?,
                "--max-bytes" => maximum = text(value)?.parse()?,
                "--max-records" => records = text(value)?.parse()?,
                "--max-records-per-set" => records_per_set = text(value)?.parse()?,
                "--max-sets" => sets = text(value)?.parse()?,
                "--filter" if !import => filter = text(value)?.parse()?,
                "--max-egos" => egos = text(value)?.parse()?,
                "--record-profile" => {
                    profile = match text(value)? {
                        "native" => Profile::NATIVE_255,
                        "little" => Profile::LITTLE_255,
                        "big" => Profile::BIG_255,
                        _ => return Err("record-profile must be native|little|big".into()),
                    }
                }
                _ => return Err("unknown or inapplicable record-line option".into()),
            }
            at += 2;
        }
        if !(1..=86400000).contains(&timeout)
            || !(1..=64 * 1024 * 1024).contains(&maximum)
            || !(1..=1000000).contains(&records)
            || !(1..=1000000).contains(&sets)
            || !(1..=RECORDS).contains(&records_per_set)
            || !(1..=4096).contains(&egos)
            || ego.as_ref().is_some_and(Vec::is_empty)
        {
            return Err("invalid finite record-line limits".into());
        }
        if !import && ego.is_none() {
            return Err("export-recordline requires --ego NAME".into());
        }
        let endpoints = DirectEndpoints {
            namestore: socket,
            identity: identity.ok_or("required --identity-socket UNIXPATH")?,
        };
        Ok((
            Self {
                input,
                ego,
                timeout: Duration::from_millis(timeout),
                bytes: maximum,
                records,
                records_per_set,
                filter,
                sets,
                batch_sets: NonZeroUsize::MIN,
                egos,
                profile,
            },
            endpoints,
        ))
    }
}
// No detached reader. The original budget is checked after synchronous OS IO;
// an individual blocked Read/Write is not advertised as preemptible.
#[derive(Debug, Default)]
struct Report {
    line: u64,
    input_bytes: usize,
    converted_records: u64,
    admitted_sets: u64,
    stored_sets: u64,
    stored_records: u64,
    failed_sets: u64,
    unapplied_sets: u64,
    unknown_sets: u64,
    staged_records: usize,
    converted_unstaged: bool,
    pending_store: bool,
    legal_eof: bool,
    exported_sets: u64,
    exported_records: u64,
    output_bytes: usize,
    natural_end: bool,
    partial_group: bool,
    local: Option<String>,
    identity_local: Option<String>,
    close_exposed: usize,
}
#[derive(Debug, Default)]
struct Failure {
    report: Report,
    original: Option<Box<dyn Error>>,
    identity_loss: Option<identity::LossCause>,
    store_loss: Option<ns::LossCause>,
    diagnostic: Option<Box<dyn Error>>,
    cleanup: Option<Box<dyn Error>>,
    flush: Option<io::Error>,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAMESTORE record-line report={:?}", self.report)?;
        if let Some(e) = &self.original {
            write!(f, "; original: {e}")?;
        }
        if let Some(e) = &self.identity_loss {
            write!(f, "; original IDENTITY loss: {e:?}")?;
        }
        if let Some(e) = &self.store_loss {
            write!(f, "; original NAMESTORE loss: {e:?}")?;
        }
        if let Some(e) = &self.diagnostic {
            write!(f, "; diagnostic: {e}")?;
        }
        if let Some(e) = &self.cleanup {
            write!(f, "; cleanup: {e}")?;
        }
        if let Some(e) = &self.flush {
            write!(f, "; output flush: {e}")?;
        }
        Ok(())
    }
}
impl Error for Failure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        let identity: Option<&(dyn Error + 'static)> = match &self.identity_loss {
            Some(identity::LossCause::Io(e)) => Some(e),
            Some(identity::LossCause::Protocol(e) | identity::LossCause::Resource(e)) => Some(e),
            Some(identity::LossCause::Ports(e)) => Some(e),
            _ => None,
        };
        let store: Option<&(dyn Error + 'static)> = match &self.store_loss {
            Some(ns::LossCause::Io(e)) => Some(e),
            Some(ns::LossCause::Protocol(e) | ns::LossCause::Resource(e)) => Some(e),
            Some(ns::LossCause::Ports(e)) => Some(e),
            _ => None,
        };
        identity
            .or(store)
            .or(self.original.as_deref())
            .or(self.diagnostic.as_deref())
            .or(self.cleanup.as_deref())
            .or_else(|| self.flush.as_ref().map(|e| e as _))
    }
}

fn summary(out: &mut impl Write, failure: &mut Failure, import: bool) {
    let r = &failure.report;
    let complete = failure.original.is_none()
        && failure.identity_loss.is_none()
        && failure.store_loss.is_none()
        && failure.flush.is_none()
        && failure.diagnostic.is_none()
        && failure.cleanup.is_none()
        && if import {
            r.legal_eof && !r.pending_store && r.unknown_sets == 0 && r.failed_sets == 0
        } else {
            r.natural_end
        };
    if let Err(error) = row(
        out,
        json!({"event":"namestore_recordline_summary","direction":if import{"import"}else{"export"},
        "complete":complete,"line":r.line,"input_bytes":r.input_bytes,"converted_records":r.converted_records,
        "admitted_sets":r.admitted_sets,"stored_sets":r.stored_sets,"stored_records":r.stored_records,
        "failed_sets":r.failed_sets,"unapplied_sets":r.unapplied_sets,"unknown_sets":r.unknown_sets,"staged_records":r.staged_records,
        "converted_unstaged_record":r.converted_unstaged,"pending_store":r.pending_store,"legal_eof":r.legal_eof,
        "exported_sets":r.exported_sets,"exported_records":r.exported_records,"output_bytes":r.output_bytes,
        "natural_end":r.natural_end,"partial_group":r.partial_group,"local":r.local,"identity_local":r.identity_local,"close_exposed":r.close_exposed,
        "identity_loss":failure.identity_loss.as_ref().map(|c|format!("{c:?}")),
        "namestore_loss":failure.store_loss.as_ref().map(|c|format!("{c:?}")),
        "error":failure.original.as_ref().map(ToString::to_string)}),
    ) {
        failure.diagnostic.get_or_insert(error);
    }
}
struct StoreBuffers {
    wire: Zeroizing<Vec<u8>>,
    sets: Zeroizing<Vec<u8>>,
}

impl StoreBuffers {
    fn new() -> Result<Self> {
        Ok(Self {
            wire: storage(MAX_MESSAGE_SIZE)?,
            sets: storage(MAX_MESSAGE_SIZE)?,
        })
    }
}

struct Meta {
    start: usize,
    end: usize,
    kind: RecordType,
    expiration: u64,
    flags: RecordFlags,
}
struct Group {
    label: String,
    owner: String,
    start_line: u64,
    end_line: u64,
    data: Zeroizing<Vec<u8>>,
    records: Vec<Meta>,
    maximum: usize,
}
impl Group {
    fn new(label: &str, owner: &str, line: u64, maximum: usize) -> Result<Self> {
        let mut records = Vec::new();
        records.try_reserve(1)?;
        Ok(Self {
            label: label.to_owned(),
            owner: owner.to_owned(),
            start_line: line,
            end_line: line,
            data: Zeroizing::new(Vec::new()),
            records,
            maximum,
        })
    }
    fn push(
        &mut self,
        kind: RecordType,
        expiration: u64,
        flags: RecordFlags,
        value: &[u8],
    ) -> Result<()> {
        if self.records.len() == self.maximum {
            return Err("record-line per-set record bound exceeded".into());
        }
        let start = self.data.len();
        let end = start
            .checked_add(value.len())
            .ok_or("record-line data overflow")?;
        if end
            .checked_add((self.records.len() + 1) * gnsrecord::RECORD_HEADER_LEN)
            .is_none_or(|n| n > MAX_MESSAGE_SIZE)
        {
            return Err("record-line group exceeds one STORE frame".into());
        }
        RecordData {
            expiration_time: expiration,
            record_type: kind,
            flags,
            data: value,
        }
        .validate_fixed_size()?;
        self.data.try_reserve(value.len())?;
        self.data.extend_from_slice(value);
        self.records.try_reserve(1)?;
        self.records.push(Meta {
            start,
            end,
            kind,
            expiration,
            flags,
        });
        Ok(())
    }
    fn encode<'a>(&self, buffers: &'a mut StoreBuffers) -> Result<&'a [u8]> {
        let mut records = Vec::new();
        records.try_reserve_exact(self.records.len())?;
        for m in &self.records {
            records.push(RecordData {
                expiration_time: m.expiration,
                record_type: m.kind,
                flags: m.flags,
                data: &self.data[m.start..m.end],
            });
        }
        let n = gnsrecord::serialize(&records, &mut buffers.wire)?;
        let set = ns::ipc::StoreSet {
            label: ns::ipc::CString::new(self.label.as_bytes())?,
            records: ns::ipc::Records::new(&buffers.wire[..n], self.records.len().try_into()?)?,
            reserved: 0,
        };
        let n = set.encoded_len()?;
        if n.checked_add(ns::ipc::STORE_PREFIX + KEY_BYTES)
            .is_none_or(|n| n > MAX_MESSAGE_SIZE)
        {
            return Err("complete record-line set cannot fit one original STORE frame".into());
        }
        let len = set.encode(&mut buffers.sets)?;
        Ok(&buffers.sets[..len])
    }
}
// The only read-ahead storage is owned and zeroized, like the current line.
struct Input<R> {
    reader: R,
    chunk: Zeroizing<[u8; 8192]>,
    at: usize,
    end: usize,
}
impl<R: Read> Input<R> {
    fn new(reader: R) -> Self {
        Self {
            reader,
            chunk: Zeroizing::new([0; 8192]),
            at: 0,
            end: 0,
        }
    }
    fn line(
        &mut self,
        line: &mut Zeroizing<Vec<u8>>,
        total: &mut usize,
        maximum: usize,
    ) -> Result<bool> {
        line.as_mut_slice().zeroize();
        line.clear();
        loop {
            if self.at == self.end {
                // Read at most the first offending byte at either cap. Reaching
                // a cap never masquerades as a real EOF.
                let allowance = (maximum.saturating_sub(*total) + 1)
                    .min(LINE_BYTES.saturating_sub(line.len()) + 1)
                    .min(self.chunk.len());
                self.chunk.as_mut_slice().zeroize();
                self.end = match self.reader.read(&mut self.chunk[..allowance]) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                };
                self.at = 0;
                if self.end == 0 {
                    return Ok(!line.is_empty());
                }
            }
            let available = &self.chunk[self.at..self.end];
            let n = available
                .iter()
                .position(|b| *b == b'\n')
                .map_or(available.len(), |n| n + 1);
            if n > maximum.saturating_sub(*total) {
                return Err("record-line complete input byte bound exceeded".into());
            }
            if n > LINE_BYTES.saturating_sub(line.len()) {
                return Err("record-line physical line bound exceeded".into());
            }
            line.try_reserve(n)?;
            line.extend_from_slice(&available[..n]);
            *total += n;
            self.at += n;
            if line.last() == Some(&b'\n') {
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(true);
            }
        }
    }
}

async fn lookup(
    name: &[u8],
    source: ns::EndpointSource,
    until: u64,
    control: &mut Control,
    failure: &mut Failure,
) -> Result<identity::Identity> {
    control.gate().await?;
    let instance = identity::Instance::new();
    let mut lookup = identity::Lookup::exact(
        &instance,
        source,
        name,
        until,
        identity::Limits {
            reconnect: false,
            operations: 1,
            ..Default::default()
        },
    )?;
    let result = async {
        loop {
            match control.drive(lookup.drive(Some(control.hard()))).await? {
                identity::LookupProgress::Finished {
                    outcome: identity::LookupOutcome::Found(ego),
                    ..
                } => return Ok(ego),
                identity::LookupProgress::Finished { outcome, .. } => {
                    failure.report.identity_local = Some(format!("{outcome:?}"));
                    return Err("record-line owner lookup did not return an existing ego".into());
                }
                identity::LookupProgress::Source(identity::Progress::Lost { cause, .. }) => {
                    failure.identity_loss.get_or_insert(cause);
                    return Err("original record-line IDENTITY source lost".into());
                }
                identity::LookupProgress::Source(identity::Progress::Unavailable(error)) => {
                    return Err(error.into());
                }
                identity::LookupProgress::Source(identity::Progress::WaitDeadline) => {
                    return Err("record-line owner lookup deadline".into());
                }
                identity::LookupProgress::Closed => {
                    return Err("record-line owner lookup closed without a result".into());
                }
                _ => {}
            }
        }
    }
    .await;
    let _close = lookup.close();
    if result.is_err() {
        // Close queues the actual original local result without further IO.
        for _ in 0..4 {
            match lookup.drive(Some(Instant::now())).await {
                Ok(identity::LookupProgress::Finished { outcome, .. }) => {
                    failure.report.identity_local = Some(format!("{outcome:?}"));
                    break;
                }
                Ok(identity::LookupProgress::Source(identity::Progress::Lost {
                    cause, ..
                })) => {
                    failure.identity_loss.get_or_insert(cause);
                }
                Ok(
                    identity::LookupProgress::Closed
                    | identity::LookupProgress::Source(identity::Progress::WaitDeadline),
                ) => break,
                Err(error) => {
                    failure.cleanup.get_or_insert(Box::new(error));
                    break;
                }
                _ => {}
            }
        }
    }
    result
}
struct Zone {
    owner: String,
    key: ns::SecretKey,
}
async fn owner(
    owner: &str,
    source: &ns::EndpointSource,
    settings: &Settings,
    zones: &mut Vec<Zone>,
    until: u64,
    control: &mut Control,
    failure: &mut Failure,
) -> Result<usize> {
    if let Some(index) = zones.iter().position(|zone| zone.owner == owner) {
        return Ok(index);
    }
    if zones.len() == settings.egos {
        return Err("record-line retained owner bound exceeded".into());
    }
    let public = gnsrecord::ZoneKey::from_ztld(owner)
        .ok()
        .map(|key| key.to_wire());
    let key = if let Some(public) = public {
        // Fixed C resolves public headers against the actual IDENTITY inventory.
        // Public text is never interpreted as imported private authority.
        control.gate().await?;
        let instance = identity::Instance::new();
        let mut monitor = identity::Client::monitor(
            &instance,
            source.duplicate()?,
            identity::Limits {
                reconnect: false,
                egos: settings.egos,
                operations: 1,
                initialization_timeout: settings.timeout,
                ..Default::default()
            },
        )?;
        let found: Result<ns::SecretKey> = async {
            loop {
                match control.drive(monitor.drive(Some(control.hard()))).await? {
                    identity::Progress::Initialized(_) => {
                        for ego in monitor.egos() {
                            if ego.public_key()? == public {
                                return Ok(ego.secret().try_clone_secret());
                            }
                        }
                        return Err("record-line public owner has no existing IDENTITY ego".into());
                    }
                    identity::Progress::Lost { cause, .. } => {
                        failure.identity_loss.get_or_insert(cause);
                        return Err("record-line public owner inventory lost".into());
                    }
                    identity::Progress::Unavailable(error) => return Err(error.into()),
                    identity::Progress::WaitDeadline => {
                        return Err("record-line public owner inventory deadline".into());
                    }
                    identity::Progress::Closed => {
                        return Err("record-line public owner inventory closed before END".into());
                    }
                    _ => {}
                }
            }
        }
        .await;
        let _close = monitor.close();
        found?
    } else {
        lookup(
            owner.as_bytes(),
            source.duplicate()?,
            until,
            control,
            failure,
        )
        .await?
        .into_secret()
    };
    zones.try_reserve(1)?;
    zones.push(Zone {
        owner: owner.to_owned(),
        key,
    });
    Ok(zones.len() - 1)
}
async fn stage_group(
    group: Group,
    settings: &Settings,
    identity: &ns::EndpointSource,
    zones: &mut Vec<Zone>,
    buffers: &mut StoreBuffers,
    batch: &mut Batch,
    sender: &mut Sender<'_, '_, impl Write>,
) -> Result<()> {
    if group.records.is_empty() {
        return Ok(());
    }
    let count = sender.failure.report.admitted_sets + u64::try_from(batch.groups())?;
    if count >= settings.sets {
        return Err("record-line set bound exceeded".into());
    }
    let zone = owner(
        &group.owner,
        identity,
        settings,
        zones,
        sender.until,
        sender.control,
        sender.failure,
    )
    .await?;
    let bytes = group.encode(buffers)?;
    if !batch.accepts(zone, zones, bytes.len()) {
        sender.flush(batch, zones).await?;
    }
    batch.stage(zone, group, bytes)?;
    sender.failure.report.staged_records = batch.records();
    if batch.full() {
        sender.flush(batch, zones).await?;
    }
    Ok(())
}

async fn import(
    settings: &Settings,
    [source, identity_source]: [ns::EndpointSource; 2],
    reader: &mut Input<impl Read>,
    out: &mut impl Write,
    failure: &mut Failure,
    control: &mut Control,
) -> Result<()> {
    control.gate().await?;
    let until = source
        .clock()
        .sample()?
        .now
        .as_micros()
        .checked_add(settings.timeout.as_micros().try_into()?)
        .filter(|n| *n != u64::MAX)
        .ok_or("record-line canonical deadline overflow")?;
    let instance = ns::Instance::new();
    let limits = ns::Limits {
        reconnect: false,
        operations: 1,
        ..Default::default()
    };
    let mut client = ns::Client::new(&instance, source, limits)?;
    let result = async {
        let mut sender = Sender {
            client: &mut client,
            control,
            failure,
            out,
            until,
        };
        let max_sets = settings
            .batch_sets
            .get()
            .min(MAX_BATCH_SETS)
            .min(limits.record_sets);
        let max_bytes =
            limits.frame_bytes.min(limits.source_bytes) - ns::ipc::STORE_PREFIX - KEY_BYTES;
        let mut batch = Batch::new(max_sets, max_bytes);
        let mut parser = ValueParser::new(settings.profile)?;
        let mut buffers = StoreBuffers::new()?;
        let mut line = Zeroizing::new(Vec::new());
        let mut zones = Vec::new();
        let mut group: Option<Group> = None;
        loop {
            sender.control.gate().await?;
            let present = reader.line(
                &mut line,
                &mut sender.failure.report.input_bytes,
                settings.bytes,
            )?;
            sender.control.gate().await?;
            if !present {
                sender.failure.report.legal_eof = true;
                if let Some(group) = group.take() {
                    stage_group(
                        group,
                        settings,
                        &identity_source,
                        &mut zones,
                        &mut buffers,
                        &mut batch,
                        &mut sender,
                    )
                    .await?;
                }
                return sender.flush(&mut batch, &zones).await;
            }
            sender.failure.report.line += 1;
            match recordline::parse(std::str::from_utf8(&line)?)? {
                Line::Empty => {}
                Line::Header {
                    label,
                    owner: next_owner,
                } => {
                    if let Some(previous) = group.take() {
                        stage_group(
                            previous,
                            settings,
                            &identity_source,
                            &mut zones,
                            &mut buffers,
                            &mut batch,
                            &mut sender,
                        )
                        .await?;
                    }
                    if batch.groups() != 0 {
                        let next = owner(
                            next_owner,
                            &identity_source,
                            settings,
                            &mut zones,
                            sender.until,
                            sender.control,
                            sender.failure,
                        )
                        .await?;
                        if !batch.accepts(next, &zones, 0) {
                            sender.flush(&mut batch, &zones).await?;
                        }
                    }
                    group = Some(Group::new(
                        label,
                        next_owner,
                        sender.failure.report.line,
                        settings.records_per_set,
                    )?);
                    sender.failure.report.staged_records = batch.records();
                }
                Line::Record {
                    record_type,
                    expiration_time,
                    flags,
                    value,
                } => {
                    let group = group
                        .as_mut()
                        .ok_or("record-line record precedes its owner header")?;
                    if sender.failure.report.converted_records == settings.records {
                        return Err("record-line record bound exceeded".into());
                    }
                    let value = parser.parse(record_type, value)?;
                    sender.failure.report.converted_records += 1;
                    sender.failure.report.converted_unstaged = true;
                    group.push(record_type, expiration_time, flags, value)?;
                    sender.failure.report.converted_unstaged = false;
                    group.end_line = sender.failure.report.line;
                    sender.failure.report.staged_records = batch.records() + group.records.len();
                }
            }
        }
    }
    .await;
    if let Some(report) = client.close() {
        failure.report.close_exposed = failure.report.close_exposed.max(report.exposed);
    }
    result
}

struct ExportBuffers {
    renderer: LineRenderer,
    group_text: Zeroizing<Vec<u8>>,
}

impl ExportBuffers {
    fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            renderer: LineRenderer::new(profile)?,
            group_text: Zeroizing::new(Vec::new()),
        })
    }
}

fn export_group(
    buffers: &mut ExportBuffers,
    label: &[u8],
    owner: &[u8],
    records: ns::ipc::Records<'_>,
    settings: &Settings,
    failure: &mut Failure,
    out: &mut impl Write,
) -> Result<()> {
    if failure.report.exported_sets == settings.sets {
        return Err("record-line export set bound before actual END; incomplete".into());
    }
    let header = buffers.renderer.header(label, owner)?;
    buffers.group_text.as_mut_slice().zeroize();
    buffers.group_text.clear();
    buffers.group_text.try_reserve(header.len())?;
    buffers.group_text.extend_from_slice(header);
    let mut count = 0;
    for record in records.records().iter() {
        let record = record?;
        // Iteration appends the apex nickname elsewhere. The public C exporter
        // excludes this synthetic NICK from replacement record sets.
        if record.record_type == RecordType::NICK && label != b"@" {
            continue;
        }
        if count == settings.records_per_set as u64 {
            return Err("record-line export per-set record bound; incomplete".into());
        }
        if failure.report.exported_records + count == settings.records {
            return Err("record-line export record bound; incomplete".into());
        }
        let line = buffers.renderer.record(record)?;
        let next = buffers
            .group_text
            .len()
            .checked_add(line.len())
            .ok_or("record-line output group overflow")?;
        if failure
            .report
            .output_bytes
            .checked_add(next)
            .is_none_or(|n| n > settings.bytes)
        {
            return Err("record-line complete output byte bound; incomplete".into());
        }
        buffers.group_text.try_reserve(line.len())?;
        buffers.group_text.extend_from_slice(line);
        count += 1;
    }
    // Empty/synthetic-only groups are ignored by the public importer. Do not
    // emit a header that might be mistaken for an explicit delete instruction.
    if count == 0 {
        return Ok(());
    }
    if failure
        .report
        .output_bytes
        .checked_add(buffers.group_text.len())
        .is_none_or(|n| n > settings.bytes)
    {
        return Err("record-line complete output byte bound; incomplete".into());
    }
    // Convert the complete logical group before emitting any of it. OS output
    // may fail after a prefix; the resulting stream is then explicitly incomplete.
    failure.report.partial_group = true;
    let mut written = 0;
    while written < buffers.group_text.len() {
        let n = match out.write(&buffers.group_text[written..]) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "record-line output made no progress",
            )
            .into());
        }
        written += n;
        failure.report.output_bytes += n;
    }
    failure.report.partial_group = false;
    failure.report.exported_sets += 1;
    failure.report.exported_records += count;
    Ok(())
}
fn export_completion(completion: ns::Completion<'_>, failure: &mut Failure) -> Result<()> {
    match completion.outcome {
        ns::Outcome::Reply(reply) if matches!(reply.view()?, ns::ipc::Response::End { .. }) => {
            failure.report.natural_end = true;
            Ok(())
        }
        ns::Outcome::Local { reason, submission } => {
            failure.report.local = Some(format!("{reason:?}, {submission:?}"));
            Err("record-line iterator retired before actual END".into())
        }
        _ => Err("unexpected record-line iterator completion".into()),
    }
}
async fn export(
    settings: &Settings,
    [source, identity_source]: [ns::EndpointSource; 2],
    out: &mut impl Write,
    failure: &mut Failure,
    control: &mut Control,
) -> Result<()> {
    control.gate().await?;
    let until = source
        .clock()
        .sample()?
        .now
        .as_micros()
        .checked_add(settings.timeout.as_micros().try_into()?)
        .filter(|n| *n != u64::MAX)
        .ok_or("record-line canonical deadline overflow")?;
    let ego = lookup(
        settings.ego.as_deref().ok_or("missing export ego")?,
        identity_source,
        until,
        control,
        failure,
    )
    .await?;
    let mut owner = ego.name().to_vec();
    if let Ok(name) = std::str::from_utf8(&owner)
        && let Ok(named_public) = gnsrecord::ZoneKey::from_ztld(name)
        && named_public.to_wire() != ego.public_key()?
    {
        owner.resize(58, 0);
        let n = gnsrecord::encode_base32(&ego.public_key()?, &mut owner)?;
        owner.truncate(n);
    }
    recordline::format_header("@", std::str::from_utf8(&owner)?, &mut [0; 514])?;
    let key = ego.into_secret();
    let instance = ns::Instance::new();
    let mut iterator = ns::ZoneIterator::new(
        &instance,
        source,
        Some(&key),
        settings.filter,
        until,
        ns::Limits {
            reconnect: false,
            operations: 1,
            credit: 1,
            ..Default::default()
        },
    )?;
    let original = iterator.operation();
    let result = async {
        let mut buffers = None;
        loop {
            match control.drive(iterator.drive(Some(control.hard()))).await? {
                ns::Progress::Record {
                    operation, reply, ..
                } => {
                    if operation != original {
                        return Err("foreign record-line iterator row".into());
                    }
                    let ns::ipc::Response::Records {
                        zone,
                        label,
                        records,
                        ..
                    } = reply.view()?
                    else {
                        return Err("unexpected record-line iterator row".into());
                    };
                    if !ns::SecretKey::from_serialized(zone.expose_serialized())?
                        .constant_time_eq(&key)
                    {
                        return Err(
                            "record-line iterator returned a different private authority".into(),
                        );
                    }
                    let buffers = match buffers {
                        Some(ref mut buffers) => buffers,
                        None => buffers.insert(ExportBuffers::new(settings.profile)?),
                    };
                    export_group(
                        buffers,
                        label.bytes(),
                        &owner,
                        records,
                        settings,
                        failure,
                        out,
                    )?;
                    control.gate().await?;
                    let _next = iterator.next(1, until)?;
                }
                ns::Progress::Completed(completion) if completion.operation == original => {
                    return export_completion(completion, failure);
                }
                ns::Progress::Completed(_) => {
                    return Err("foreign record-line iterator completion".into());
                }
                ns::Progress::Lost { cause, .. } => {
                    failure.store_loss.get_or_insert(cause);
                    return Err("original record-line iterator lost; cursor not replayed".into());
                }
                ns::Progress::Unavailable(error) => return Err(error.into()),
                ns::Progress::WaitDeadline => {
                    return Err("record-line iterator deadline before actual END".into());
                }
                ns::Progress::Closed => {
                    return Err("record-line iterator closed before actual END".into());
                }
                _ => {}
            }
        }
    }
    .await;
    if let Some(report) = iterator.close().or_else(|| iterator.take_close_report()) {
        failure.report.close_exposed = failure.report.close_exposed.max(report.exposed);
    }
    if result.is_err() {
        for _ in 0..4 {
            match iterator.drive(Some(Instant::now())).await {
                Ok(ns::Progress::Completed(completion)) if completion.operation == original => {
                    let _terminal = export_completion(completion, failure);
                    break;
                }
                Ok(ns::Progress::Lost { cause, .. }) => {
                    failure.store_loss.get_or_insert(cause);
                }
                Ok(ns::Progress::Closed | ns::Progress::WaitDeadline) => break,
                Err(error) => {
                    failure.cleanup.get_or_insert(Box::new(error));
                    break;
                }
                _ => {}
            }
        }
    }
    result
}
pub(super) fn help(out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "namestore import-recordline <UNIXPATH> --identity-socket <UNIXPATH> [--input FILE|-] [OPTIONS]"
    )?;
    writeln!(
        out,
        "namestore export-recordline <UNIXPATH> --identity-socket <UNIXPATH> --ego NAME [OPTIONS]"
    )?;
    writeln!(
        out,
        "Record-line: <label>.<existing-ego-or-typed-public-key>: then indented TYPE EXPIRATION [pSrsC] VALUE. p=public, absent p=private; S=supplemental, r=relative microseconds, s=shadow, C=critical. Header-only groups are ignored. Import replaces each nonempty adjacent header group via one original atomic STORE; no whole-file transaction/replay. Export text goes to stdout, completion diagnostics to stderr; actual iterator END and exit0 are required. Export --filter U16 defaults0 (standard visibility; include-maintenance1/omit-private2). This is not a raw database backup. Returned maintenance/unknown flags and unrepresentable text fail rather than lose data. --timeout-ms default30000, --max-bytes default16777216 (input/import or output/export), --max-records/--max-sets default65536, --max-records-per-set default4095 (actual STORE frame may impose less), --max-egos default128, --record-profile native|little|big. Input lines<={LINE_BYTES} bytes; complete groups must fit one actual STORE frame; synchronous OS IO cannot be preempted."
    )?;
    Ok(())
}
pub(super) fn run(args: &[OsString], import_mode: bool, out: &mut impl Write) -> Result<()> {
    let (settings, paths) = Settings::read(args, import_mode)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut failure = Failure::default();
    let mut original_hard = None;
    let result = runtime.block_on(async {
        let source = ns::EndpointSource::unix(paths.namestore);
        let identity = ns::EndpointSource::unix_with_clock(paths.identity, source.clock());
        let endpoints = [source, identity];
        let mut control = Control::new(settings.timeout, "record-line")?;
        original_hard = Some(control.hard());
        control.gate().await?;
        let result = if import_mode {
            let reader: Box<dyn Read> = match &settings.input {
                Some(path) => Box::new(File::open(path)?),
                None => Box::new(io::stdin()),
            };
            let mut reader = Input::new(reader);
            import(
                &settings,
                endpoints,
                &mut reader,
                out,
                &mut failure,
                &mut control,
            )
            .await
        } else {
            export(&settings, endpoints, out, &mut failure, &mut control).await
        };
        let final_gate = control.gate().await;
        result.and(final_gate)
    });
    failure.original = result.err();
    // Flush before describing success. A later diagnostic error independently
    // fails the command and cannot erase real committed group counts.
    if let Err(error) = out.flush() {
        failure.flush.get_or_insert(error);
    }
    if original_hard.is_some_and(|hard| Instant::now() >= hard) && failure.original.is_none() {
        failure.original = Some(
            io::Error::new(
                io::ErrorKind::TimedOut,
                "original record-line deadline during output",
            )
            .into(),
        );
    }
    if import_mode {
        summary(out, &mut failure, true);
        if let Err(error) = out.flush() {
            failure.flush.get_or_insert(error);
        }
    } else {
        let mut diagnostics = io::stderr().lock();
        summary(&mut diagnostics, &mut failure, false);
        if let Err(error) = diagnostics.flush() {
            failure.diagnostic.get_or_insert_with(|| Box::new(error));
        }
    }
    if original_hard.is_some_and(|hard| Instant::now() >= hard) && failure.original.is_none() {
        failure.original = Some(
            io::Error::new(
                io::ErrorKind::TimedOut,
                "original record-line deadline during terminal output",
            )
            .into(),
        );
    }
    finish(failure)
}

pub(super) async fn import_configured(
    endpoints: [ns::EndpointSource; 2],
    batch_sets: NonZeroUsize,
) -> Result<()> {
    let settings = Settings::configured_input(batch_sets);
    let mut control = Control::new(settings.timeout, "NAMESTORE stdin")?;
    let mut input = Input::new(io::stdin());
    let mut failure = Failure::default();
    let result = import(
        &settings,
        endpoints,
        &mut input,
        &mut io::sink(),
        &mut failure,
        &mut control,
    )
    .await;
    failure.original = result.and(control.gate().await).err();
    finish(failure)
}

fn finish(failure: Failure) -> Result<()> {
    if failure.original.is_some()
        || failure.cleanup.is_some()
        || failure.identity_loss.is_some()
        || failure.store_loss.is_some()
        || failure.diagnostic.is_some()
        || failure.flush.is_some()
    {
        Err(Box::new(failure))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_reuses_scratch_without_emitting_a_lossy_group() -> Result<()> {
        let settings = Settings::configured_input(NonZeroUsize::MIN);
        let mut buffers = ExportBuffers::new(settings.profile)?;
        let mut failure = Failure::default();
        let mut output = Vec::new();
        let address = RecordData {
            expiration_time: 3_600_000_000,
            record_type: RecordType::A,
            flags: RecordFlags::PRIVATE.union(RecordFlags::RELATIVE_EXPIRATION),
            data: &[192, 0, 2, 51],
        };
        let lossy = RecordData {
            record_type: RecordType::TXT,
            data: b"text\0tail",
            ..address
        };
        let mut wire = [0; 128];
        let len = gnsrecord::serialize(&[address, lossy], &mut wire)?;
        let Err(error) = export_group(
            &mut buffers,
            b"lossy",
            b"zone",
            ns::ipc::Records::new(&wire[..len], 2)?,
            &settings,
            &mut failure,
            &mut output,
        ) else {
            return Err("a value with an unrepresentable tail must fail before any output".into());
        };
        assert_eq!(
            error.to_string(),
            "record-line text cannot preserve the original binary value"
        );
        assert!(output.is_empty());

        let len = gnsrecord::serialize(&[address], &mut wire)?;
        for label in [b"first".as_slice(), b"second"] {
            export_group(
                &mut buffers,
                label,
                b"zone",
                ns::ipc::Records::new(&wire[..len], 1)?,
                &settings,
                &mut failure,
                &mut output,
            )?;
        }
        assert_eq!(
            output,
            b"first.zone:\n  A 3600000000 [r] 192.0.2.51\nsecond.zone:\n  A 3600000000 [r] 192.0.2.51\n"
        );
        assert_eq!(failure.report.exported_sets, 2);
        assert_eq!(failure.report.exported_records, 2);
        Ok(())
    }
}

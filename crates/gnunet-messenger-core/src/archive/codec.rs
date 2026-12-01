use super::*;
use zeroize::Zeroize;

pub(super) struct ResidentOriginal<'a> {
    pub bytes: &'a [u8],
    #[cfg(feature = "std")]
    pub shared: Option<&'a triomphe::Arc<OwnedBytes>>,
}

impl<'a> ResidentOriginal<'a> {
    pub fn new(frames: &'a FrameStore<'_>, frame: &'a RetainedFrame) -> Result<Self, Error> {
        Ok(Self {
            bytes: frames.expose(frame)?,
            #[cfg(feature = "std")]
            shared: frame.shared(),
        })
    }
}

pub(super) trait ArchiveSink {
    fn append(&mut self, value: &[u8]) -> Result<(), Error>;

    fn original(
        &mut self,
        _room: &Hash,
        _hash: &Hash,
        value: ResidentOriginal<'_>,
    ) -> Result<(), Error> {
        self.append(value.bytes)
    }

    fn archived_original(
        &mut self,
        _room: &Hash,
        _hash: &Hash,
        _range: ArchiveOriginalRange,
    ) -> Result<(), Error> {
        Err(Fault::NotReady.into())
    }
}

pub(super) trait CheckpointSink: ArchiveSink {
    fn position(&self) -> usize;
    fn fill_count(&mut self, at: usize, count: u64) -> Result<(), Error>;
}

fn fill_count(data: &mut [u8], at: usize, count: u64) -> Result<(), Error> {
    let prefix = data
        .get_mut(at..)
        .and_then(|tail| tail.first_chunk_mut())
        .ok_or(Fault::Conflict)?;
    *prefix = count.to_be_bytes();
    Ok(())
}

#[cfg(feature = "alloc")]
pub(super) struct SizingSink {
    len: usize,
    maximum: usize,
}

#[cfg(feature = "alloc")]
impl SizingSink {
    pub fn new(maximum: usize) -> Self {
        Self { len: 0, maximum }
    }

    #[cfg(feature = "std")]
    pub fn exclude(&mut self, shared_bytes: usize) -> Result<(), Error> {
        self.len = self.len.checked_sub(shared_bytes).ok_or(Fault::Conflict)?;
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl ArchiveSink for SizingSink {
    fn append(&mut self, value: &[u8]) -> Result<(), Error> {
        let len = self.len.checked_add(value.len()).ok_or(Fault::Overflow)?;
        if len > self.maximum {
            return Err(Fault::Capacity.into());
        }
        self.len = len;
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl CheckpointSink for SizingSink {
    fn position(&self) -> usize {
        self.len
    }

    fn fill_count(&mut self, _at: usize, _count: u64) -> Result<(), Error> {
        Ok(())
    }
}

#[cfg(feature = "alloc")]
pub(super) struct OwnedSink {
    data: Zeroizing<Vec<u8>>,
    expected: usize,
}

#[cfg(feature = "alloc")]
impl OwnedSink {
    pub fn new(size: SizingSink) -> Result<Self, Error> {
        let mut data = Zeroizing::new(Vec::new());
        data.try_reserve_exact(size.len)
            .map_err(|_| Fault::Capacity)?;
        if data.capacity() > size.maximum {
            return Err(Fault::Capacity.into());
        }
        Ok(Self {
            data,
            expected: size.len,
        })
    }

    pub fn into_body(self) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.data.len() != self.expected {
            return Err(Fault::Conflict.into());
        }
        Ok(self.data)
    }

    #[cfg(feature = "std")]
    pub fn capacity(&self) -> usize {
        self.data.capacity()
    }
}

#[cfg(feature = "alloc")]
impl ArchiveSink for OwnedSink {
    fn append(&mut self, value: &[u8]) -> Result<(), Error> {
        if value.len() > self.expected - self.data.len() {
            return Err(Fault::Conflict.into());
        }
        self.data.extend_from_slice(value);
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl CheckpointSink for OwnedSink {
    fn position(&self) -> usize {
        self.data.len()
    }

    fn fill_count(&mut self, at: usize, count: u64) -> Result<(), Error> {
        fill_count(&mut self.data, at, count)
    }
}

pub(super) struct SliceSink<'output> {
    data: &'output mut [u8],
    written: usize,
}

impl<'output> SliceSink<'output> {
    pub fn new(data: &'output mut [u8]) -> Self {
        Self { data, written: 0 }
    }

    pub fn expose(&self) -> &[u8] {
        &self.data[..self.written]
    }

    pub fn position(&self) -> usize {
        self.written
    }

    pub fn into_len_for_storage(mut self) -> usize {
        core::mem::take(&mut self.written)
    }

    pub fn append_from(
        &mut self,
        size: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let end = self.written.checked_add(size).ok_or(Fault::Overflow)?;
        let output = self
            .data
            .get_mut(self.written..end)
            .ok_or(Fault::Capacity)?;
        // A reader may modify the destination before failing. Include that
        // entire range in the prefix erased when this encoder is dropped.
        self.written = end;
        write(output)
    }
}

impl ArchiveSink for SliceSink<'_> {
    fn append(&mut self, value: &[u8]) -> Result<(), Error> {
        self.append_from(value.len(), |output| {
            output.copy_from_slice(value);
            Ok(())
        })
    }
}

impl CheckpointSink for SliceSink<'_> {
    fn position(&self) -> usize {
        self.position()
    }

    fn fill_count(&mut self, at: usize, count: u64) -> Result<(), Error> {
        fill_count(&mut self.data[..self.written], at, count)
    }
}

impl Drop for SliceSink<'_> {
    fn drop(&mut self) {
        self.data[..self.written].zeroize();
    }
}

pub(super) struct Encoder<S>(S);

impl<S: CheckpointSink> Encoder<S> {
    /// Fill the fixed-width count after writing the selected rows, so the
    /// selection and any index lookups run once per output.
    pub fn counted_rows<T>(
        &mut self,
        rows: impl IntoIterator<Item = T>,
        mut write: impl FnMut(&mut Self, T) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let at = self.0.position();
        self.u64(0)?;
        let mut count = 0u64;
        for row in rows {
            write(self, row)?;
            count = count.checked_add(1).ok_or(Fault::Overflow)?;
        }
        self.0.fill_count(at, count)
    }
}

impl<S: ArchiveSink> Encoder<S> {
    pub fn new(output: S) -> Self {
        Self(output)
    }

    pub fn finish(self) -> S {
        self.0
    }

    pub fn raw(&mut self, value: &[u8]) -> Result<(), Error> {
        self.0.append(value)
    }

    pub fn u8(&mut self, v: u8) -> Result<(), Error> {
        self.raw(&[v])
    }
    pub fn bool(&mut self, v: bool) -> Result<(), Error> {
        self.u8(u8::from(v))
    }
    pub fn u64(&mut self, v: u64) -> Result<(), Error> {
        self.raw(&v.to_be_bytes())
    }
    pub fn size(&mut self, v: usize) -> Result<(), Error> {
        self.u64(u64::try_from(v).map_err(|_| Fault::Overflow)?)
    }

    pub fn bytes(&mut self, v: &[u8]) -> Result<(), Error> {
        self.size(v.len())?;
        self.raw(v)
    }
    pub fn slot(&mut self, v: Slot) -> Result<(), Error> {
        self.size(v.index)?;
        self.u64(v.generation)
    }
    pub fn contact(&mut self, key: ContactKey) -> Result<(), Error> {
        self.slot(key.slot())
    }
    pub fn opt_array<const N: usize>(&mut self, v: Option<&[u8; N]>) -> Result<(), Error> {
        self.bool(v.is_some())?;
        if let Some(v) = v {
            self.raw(v)?
        }
        Ok(())
    }
    pub fn opt_u64(&mut self, v: Option<u64>) -> Result<(), Error> {
        self.bool(v.is_some())?;
        if let Some(v) = v {
            self.u64(v)?
        }
        Ok(())
    }
    pub fn opt_bytes(&mut self, v: Option<&[u8]>) -> Result<(), Error> {
        self.bool(v.is_some())?;
        if let Some(v) = v {
            self.bytes(v)?
        }
        Ok(())
    }
    pub fn original(
        &mut self,
        room: &Hash,
        hash: &Hash,
        v: Option<ResidentOriginal<'_>>,
    ) -> Result<(), Error> {
        self.bool(v.is_some())?;
        if let Some(v) = v {
            self.size(v.bytes.len())?;
            self.0.original(room, hash, v)?;
        }
        Ok(())
    }
    pub fn archived_original(
        &mut self,
        room: &Hash,
        hash: &Hash,
        range: ArchiveOriginalRange,
    ) -> Result<(), Error> {
        self.bool(true)?;
        self.size(range.length())?;
        self.0.archived_original(room, hash, range)
    }
    pub fn profile(&mut self, p: wire::profile::Profile) -> Result<(), Error> {
        self.u8(match p.endian {
            wire::profile::Endian::Little => 0,
            wire::profile::Endian::Big => 1,
        })?;
        self.size(p.file_name_bytes)
    }
    pub fn layout(&mut self, p: OriginalLayout) -> Result<(), Error> {
        match p.body {
            BodyLayout::Explicit(profile) => {
                self.u8(1)?;
                self.profile(profile)?
            }
            BodyLayout::Portable => self.u8(0)?,
        };
        self.profile(p.padding)?;
        match p.signer {
            None => self.u8(0),
            Some(OriginalSigner::Member(v)) => {
                self.u8(1)?;
                self.raw(&v)
            }
            Some(OriginalSigner::Peer(v)) => {
                self.u8(2)?;
                self.raw(&v)
            }
        }
    }
    pub fn role(&mut self, r: SourceRole) -> Result<(), Error> {
        match r {
            SourceRole::Client => self.u8(0),
            SourceRole::Peer(p) => {
                self.u8(1)?;
                self.raw(&p)
            }
            SourceRole::ServiceSigner(p) => {
                self.u8(2)?;
                self.raw(&p)
            }
        }
    }
    pub fn source(&mut self, s: SourceObservation) -> Result<(), Error> {
        self.slot(s.room)?;
        self.slot(s.source)?;
        self.role(s.role)
    }
}
pub(super) fn pad(v: wire::padding::Decode) -> u8 {
    match v {
        wire::padding::Decode::Absent => 0,
        wire::padding::Decode::Required => 1,
        wire::padding::Decode::Detect => 2,
    }
}
pub(super) fn read_pad(r: &mut InputDecoder<impl Input>) -> Result<wire::padding::Decode, Error> {
    match r.u8()? {
        0 => Ok(wire::padding::Decode::Absent),
        1 => Ok(wire::padding::Decode::Required),
        2 => Ok(wire::padding::Decode::Detect),
        _ => Err(Fault::Malformed.into()),
    }
}
pub(super) fn phase(v: MessagePhase) -> u8 {
    match v {
        MessagePhase::AwaitingSender => 0,
        MessagePhase::AwaitingParents => 1,
        MessagePhase::AwaitingEpoch => 2,
        MessagePhase::Ready => 3,
        MessagePhase::Applied => 4,
        MessagePhase::Deleted => 5,
        MessagePhase::Rejected => 6,
    }
}
pub(super) fn read_phase(r: &mut InputDecoder<impl Input>) -> Result<MessagePhase, Error> {
    match r.u8()? {
        0 => Ok(MessagePhase::AwaitingSender),
        1 => Ok(MessagePhase::AwaitingParents),
        2 => Ok(MessagePhase::AwaitingEpoch),
        3 => Ok(MessagePhase::Ready),
        4 => Ok(MessagePhase::Applied),
        5 => Ok(MessagePhase::Deleted),
        6 => Ok(MessagePhase::Rejected),
        _ => Err(Fault::Malformed.into()),
    }
}
pub(super) fn session_phase(v: SessionPhase) -> u8 {
    match v {
        SessionPhase::Joining => 0,
        SessionPhase::Active => 1,
        SessionPhase::Closing => 2,
        SessionPhase::Completed => 3,
    }
}
pub(super) fn read_session_phase(r: &mut InputDecoder<impl Input>) -> Result<SessionPhase, Error> {
    match r.u8()? {
        0 => Ok(SessionPhase::Joining),
        1 => Ok(SessionPhase::Active),
        2 => Ok(SessionPhase::Closing),
        3 => Ok(SessionPhase::Completed),
        _ => Err(Fault::Malformed.into()),
    }
}

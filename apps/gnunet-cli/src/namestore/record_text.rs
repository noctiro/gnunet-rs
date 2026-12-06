//! Per-operation scratch for NAMESTORE's original record text codecs.

use super::Result;
use gnunet::{
    gnsrecord::{RecordData, RecordType},
    gnsrecord_text::{self, Codec, Profile, Workspace, recordline},
    idna,
    wire::MAX_MESSAGE_SIZE,
};
use zeroize::Zeroizing;

const TEXT_BYTES: usize = 262140;
pub(super) const LINE_BYTES: usize = TEXT_BYTES + 512;

pub(super) fn storage(size: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    bytes.try_reserve_exact(size)?;
    bytes.resize(size, 0);
    Ok(bytes)
}

struct Scratch {
    stage: Zeroizing<Vec<u8>>,
    names: Zeroizing<Vec<u8>>,
    work: Zeroizing<Vec<u8>>,
    idna: idna::Workspace,
    profile: Profile,
}

impl Scratch {
    fn new(profile: Profile, stage_bytes: usize) -> Result<Self> {
        Ok(Self {
            stage: storage(stage_bytes)?,
            names: storage(1024)?,
            work: storage(4096)?,
            idna: idna::Workspace::new(),
            profile,
        })
    }

    fn run<T>(
        &mut self,
        convert: impl FnOnce(&mut Codec<'_, idna::Backend<'_>>) -> Result<T>,
    ) -> Result<T> {
        let idna = idna::Backend::new(
            &mut self.idna,
            idna::Limits::GNUNET,
            idna::NativeProfile::Libunistring1_5Unicode18_0,
        );
        let mut codec = Codec::new(
            &idna,
            Workspace::new(&mut self.stage, &mut self.names, &mut self.work),
            self.profile,
            gnsrecord_text::Limits {
                input_bytes: TEXT_BYTES,
                output_bytes: TEXT_BYTES,
                ..Default::default()
            },
        )?;
        convert(&mut codec)
    }
}

pub(in crate::namestore) struct ValueParser {
    scratch: Scratch,
    value: Zeroizing<Vec<u8>>,
}

impl ValueParser {
    pub(in crate::namestore) fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            scratch: Scratch::new(profile, MAX_MESSAGE_SIZE)?,
            value: storage(MAX_MESSAGE_SIZE)?,
        })
    }

    pub(in crate::namestore) fn parse(&mut self, kind: RecordType, text: &str) -> Result<&[u8]> {
        let len = self
            .scratch
            .run(|codec| Ok(codec.string_to_value(kind, text, &mut self.value)?))?;
        Ok(&self.value[..len])
    }
}

pub(in crate::namestore) struct TextRenderer {
    scratch: Scratch,
    text: Zeroizing<Vec<u8>>,
}

impl TextRenderer {
    pub(in crate::namestore) fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            scratch: Scratch::new(profile, TEXT_BYTES)?,
            text: storage(TEXT_BYTES)?,
        })
    }

    pub(in crate::namestore) fn render(&mut self, record: RecordData<'_>) -> Result<&str> {
        self.render_with(record, None)
    }

    fn render_with(
        &mut self,
        record: RecordData<'_>,
        roundtrip: Option<&mut [u8]>,
    ) -> Result<&str> {
        let output = self.text.as_mut_slice();
        self.scratch.run(move |codec| {
            let len = codec.value_to_string(record.record_type, record.data, output)?;
            let text = std::str::from_utf8(&output[..len])?;
            if let Some(value) = roundtrip {
                // Some official string schemas stop at NUL. A backup must
                // preserve the complete original value.
                let len = codec.string_to_value(record.record_type, text, value)?;
                if value[..len] != *record.data {
                    return Err("record-line text cannot preserve the original binary value".into());
                }
            }
            Ok(text)
        })
    }
}

pub(in crate::namestore) struct LineRenderer {
    renderer: TextRenderer,
    roundtrip: Zeroizing<Vec<u8>>,
    line: Zeroizing<Vec<u8>>,
}

impl LineRenderer {
    pub(in crate::namestore) fn new(profile: Profile) -> Result<Self> {
        Ok(Self {
            renderer: TextRenderer::new(profile)?,
            roundtrip: storage(MAX_MESSAGE_SIZE)?,
            line: storage(LINE_BYTES)?,
        })
    }

    pub(in crate::namestore) fn header(&mut self, label: &[u8], owner: &[u8]) -> Result<&[u8]> {
        let len = recordline::format_header(
            std::str::from_utf8(label)?,
            std::str::from_utf8(owner)?,
            &mut self.line,
        )?;
        Ok(&self.line[..len])
    }

    pub(in crate::namestore) fn record(&mut self, record: RecordData<'_>) -> Result<&[u8]> {
        let value = self
            .renderer
            .render_with(record, Some(&mut self.roundtrip))?;
        let len = recordline::format_record(
            record.record_type,
            record.expiration_time,
            record.flags,
            value,
            &mut self.line,
        )?;
        Ok(&self.line[..len])
    }
}

//! Native NAMESTORE text and round-trip-safe record-line displays.
use super::{Display, RecordData, RecordFlags, RecordType, Result, TextRenderer, ipc};
use crate::namestore::record_text::LineRenderer;
use gnunet::{
    gnsrecord_text::{Profile, type_name},
    types::AbsoluteTime,
};
use gnunet_program_host::diagnostics;
use std::io::Write;

const OUTPUT_BYTES: usize = 16 * 1024 * 1024;

enum Format {
    Plain(TextRenderer),
    RecordLine(LineRenderer),
}

impl Format {
    fn new(recordline: bool) -> Result<Self> {
        let profile = Profile::NATIVE_255;
        if recordline {
            Ok(Self::RecordLine(LineRenderer::new(profile)?))
        } else {
            Ok(Self::Plain(TextRenderer::new(profile)?))
        }
    }
}

pub(super) struct Writer<'a, 'spec, W> {
    out: &'a mut W,
    spec: &'spec Display,
    format: Option<Format>,
    remaining: usize,
}

impl<'a, 'spec, W: Write> Writer<'a, 'spec, W> {
    pub(super) fn new(out: &'a mut W, spec: &'spec Display) -> Self {
        Self {
            out,
            spec,
            format: None,
            remaining: OUTPUT_BYTES,
        }
    }

    pub(super) fn records(
        &mut self,
        owner: &[u8],
        label: &[u8],
        records: ipc::Records<'_>,
    ) -> Result<()> {
        let mut header = false;
        for record in records.records().iter() {
            let record = record?;
            if (label != b"@" && record.record_type == RecordType::NICK)
                || self
                    .spec
                    .kind
                    .is_some_and(|kind| kind != record.record_type)
            {
                continue;
            }
            let format = match self.format {
                Some(ref mut format) => format,
                None => self.format.insert(Format::new(self.spec.recordline)?),
            };
            match format {
                Format::RecordLine(renderer) => {
                    if !header {
                        write(
                            self.out,
                            &mut self.remaining,
                            &[renderer.header(label, owner)?],
                        )?;
                    }
                    write(self.out, &mut self.remaining, &[renderer.record(record)?])?;
                }
                Format::Plain(renderer) => {
                    if !header {
                        write(self.out, &mut self.remaining, &[label, b".", owner, b":\n"])?;
                    }
                    plain_record(self.out, &mut self.remaining, renderer, record)?;
                }
            }
            header = true;
        }
        if header {
            self.out.flush()?;
        }
        Ok(())
    }

    pub(super) fn synchronized(&mut self) -> Result<()> {
        write(
            self.out,
            &mut self.remaining,
            &[b"Monitor is now in sync.\n"],
        )?;
        self.out.flush()?;
        Ok(())
    }

    pub(super) fn replenish(&mut self) {
        self.remaining = OUTPUT_BYTES;
    }
}

fn plain_record(
    out: &mut impl Write,
    remaining: &mut usize,
    renderer: &mut TextRenderer,
    record: RecordData<'_>,
) -> Result<()> {
    let value = renderer.render(record);
    let (Some(kind), Ok(value)) = (type_name(record.record_type), value) else {
        let kind = record.record_type.value().to_string();
        return write(
            out,
            remaining,
            &[
                b"\tCorrupt or unsupported record of type ",
                kind.as_bytes(),
                b"\n",
            ],
        );
    };
    let expires = if record.flags.contains(RecordFlags::RELATIVE_EXPIRATION) {
        diagnostics::relative_time(record.expiration_time, true)
    } else {
        diagnostics::absolute_time(AbsoluteTime::from_micros(record.expiration_time))?
    };
    let visibility = if record.flags.contains(RecordFlags::PRIVATE) {
        b"PRIVATE".as_slice()
    } else {
        b"PUBLIC"
    };
    let shadow = if record.flags.contains(RecordFlags::SHADOW) {
        b"SHADOW".as_slice()
    } else {
        b""
    };
    let maintenance = if record.flags.contains(RecordFlags::MAINTENANCE) {
        b"MAINTENANCE".as_slice()
    } else {
        b""
    };
    write(
        out,
        remaining,
        &[
            b"\t",
            kind.as_bytes(),
            b": ",
            value.as_bytes(),
            b" (",
            &expires,
            b")\t",
            visibility,
            b"\t",
            shadow,
            b"\t",
            maintenance,
            b"\n",
        ],
    )
}

fn write(out: &mut impl Write, remaining: &mut usize, parts: &[&[u8]]) -> Result<()> {
    let length = parts.iter().try_fold(0usize, |length, part| {
        length
            .checked_add(part.len())
            .ok_or("NAMESTORE display length overflow")
    })?;
    *remaining = remaining
        .checked_sub(length)
        .ok_or("NAMESTORE output byte bound exceeded")?;
    for part in parts {
        out.write_all(part)?;
    }
    Ok(())
}

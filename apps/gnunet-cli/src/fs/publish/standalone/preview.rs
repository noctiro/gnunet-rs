//! Official text output over the bounded offline FS extraction worker.
use super::{Result, RootKeywords};
use gnunet::{
    fs::{directory, metadata as md},
    fs_host::extraction::{ExtractedObject, MetadataSettings, Policy, metadata_type_name},
    types::AbsoluteTime,
};
use gnunet_program_host::{format, locale::Translations};
use std::{
    io::{self, Write},
    path::PathBuf,
    time::Instant,
};

pub(super) struct Display<'a> {
    pub keywords: &'a RootKeywords,
    pub verbose: u32,
    pub translations: &'a dyn Translations,
}

struct Headings {
    metadata: Vec<u8>,
    keywords: Vec<u8>,
}

impl Headings {
    fn translated(translations: &dyn Translations) -> io::Result<Self> {
        Ok(Self {
            metadata: translations.gettext(Some(b"gnunet"), b"Meta data for file `%s' (%s)\n")?,
            keywords: translations.gettext(Some(b"gnunet"), b"Keywords for file `%s' (%s)\n")?,
        })
    }
}

pub(super) fn run(
    source: PathBuf,
    hard: Instant,
    metadata: MetadataSettings,
    creation_time: Option<AbsoluteTime>,
    display: Display<'_>,
    out: &mut crate::fs::Output<'_, impl Write>,
) -> Result<()> {
    let no_explicit = RootKeywords::default();
    let headings = Headings::translated(display.translations)?;
    crate::fs::extract::inspect(
        source,
        hard,
        metadata,
        Policy {
            creation_time,
            ..Default::default()
        },
        out,
        |out, _, object| {
            let explicit = if object.relative.as_os_str().is_empty() {
                display.keywords
            } else {
                &no_explicit
            };
            row(out, object, explicit, &headings)
        },
        crate::fs::extract::Display::Official {
            verbose: display.verbose,
        },
    )
}

fn row(
    out: &mut dyn Write,
    object: &ExtractedObject,
    explicit: &RootKeywords,
    headings: &Headings,
) -> io::Result<()> {
    let md::Decoded::Present(metadata) =
        md::decode_uncompressed(&object.metadata, md::Limits::default(), md::Mode::Strict)
            .map_err(io::Error::other)?
    else {
        return Err(io::Error::other("extracted metadata is a null marker"));
    };
    let filename = directory::filename(metadata.items()).unwrap_or(b"(null)");
    let (size, unit) = display_size(object.source_bytes);
    let size = format!("{size} {unit}");
    let args = [
        format::Argument::Bytes(filename),
        format::Argument::Bytes(size.as_bytes()),
    ];
    out.write_all(&format::render(&headings.metadata, &args)?)?;
    for item in metadata
        .items()
        .filter(|item| item.kind != md::GNUNET_ORIGINAL_FILENAME)
    {
        if let Some(value) = item.text() {
            if let Some(name) = metadata_type_name(item.kind) {
                write!(out, "\t{name} - ")?;
            } else {
                write!(out, "\t{} - ", item.kind)?;
            }
            out.write_all(value)?;
            out.write_all(b"\n")?;
        }
    }
    out.write_all(&format::render(&headings.keywords, &args)?)?;
    let terms = explicit
        .with_automatic(&object.keywords)
        .map_err(io::Error::other)?;
    let mut text = Vec::new();
    for term in terms {
        text.clear();
        text.extend(term.bytes());
        out.write_all(b"\t")?;
        out.write_all(&text)?;
        out.write_all(b"\n")?;
    }
    out.write_all(b"\n")?;
    out.flush()
}

fn display_size(mut size: u64) -> (u64, &'static str) {
    let mut unit = "b";
    for next in ["KiB", "MiB", "GiB", "TiB"] {
        if size <= 5 * 1024 {
            break;
        }
        size /= 1024;
        unit = next;
    }
    (size, unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, rc::Rc};

    struct Catalog;

    impl Translations for Catalog {
        fn gettext(&self, domain: Option<&[u8]>, message: &[u8]) -> io::Result<Vec<u8>> {
            Ok(match (domain, message) {
                (Some(b"libextractor"), b"title") => b"titre".to_vec(),
                (Some(b"gnunet"), b"Meta data for file `%s' (%s)\n") => b"M %2$s %1$s\n".to_vec(),
                (Some(b"gnunet"), b"Keywords for file `%s' (%s)\n") => b"K %s %s\n".to_vec(),
                (Some(b"gnunet"), warning)
                    if warning.starts_with(b"Unknown metadata type in metadata option") =>
                {
                    b"? %s\n".to_vec()
                }
                _ => message.to_vec(),
            })
        }

        fn ngettext(&self, _: Option<&[u8]>, _: &[u8], _: &[u8], _: u64) -> io::Result<Vec<u8>> {
            Err(io::Error::other("unexpected plural template"))
        }
    }

    #[test]
    fn localized_publish_options_and_preview_preserve_official_type_names() -> Result<()> {
        let arguments = super::super::Arguments::new();
        let run = arguments.options().run_translated(
            b"gnunet-publish",
            [
                "gnunet-publish",
                "-e",
                "-m",
                "titre:café:a",
                "-m",
                "other:50%",
                "-m",
                "unknown:x",
                "-m",
                "original filename:paper",
            ]
            .map(OsString::from),
            false,
            Rc::new(Catalog),
        );
        if run.code <= 0 || run.output.stdout != b"? other:50%\n" || !run.output.stderr.is_empty() {
            return Err(format!("unexpected publisher option result: {run:?}").into());
        }
        let object = ExtractedObject {
            relative: PathBuf::new(),
            directory: false,
            source_bytes: 7,
            metadata: arguments.metadata.try_borrow()?.encode(Policy::default())?,
            keywords: vec![b"paper".to_vec()],
            provider: None,
        };
        let mut out = Vec::new();
        let headings = Headings::translated(&*run.output.translations())?;
        row(&mut out, &object, &RootKeywords::default(), &headings)?;
        if out != "M 7 b paper\n\tunknown - other:50%\n\ttitle - café:a\n\tunknown - x\nK paper 7 b\n\tpaper\n\n".as_bytes() {
            return Err(format!("unexpected preview: {}", String::from_utf8_lossy(&out)).into());
        }
        Ok(())
    }
}

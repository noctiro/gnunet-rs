//! Imported metadata combined with fields observed on the original file.
use super::*;

fn item(kind: u32, format: md::Format, data: &[u8]) -> md::Item<'_> {
    md::Item {
        kind,
        format,
        data,
        plugin: None,
        mime: None,
    }
}

fn wire(items: &[md::Item<'_>]) -> Result<Vec<u8>, md::Error> {
    let mut order = vec![0; items.len()];
    let mut plain = [0; 1024];
    let plan = md::plan_uncompressed(
        items,
        &mut order,
        &mut plain,
        md::Limits::default(),
        md::Options::default(),
    )?;
    let mut bytes = vec![0; plan.report().wire_bytes];
    plan.write(&mut bytes)?;
    Ok(bytes)
}

fn extract(path: &Path, input: &[md::Item<'_>], policy: Policy) -> Result<Vec<u8>, Error> {
    let settings = MetadataSettings::default();
    let limits = Limits::default();
    policy.validate(limits)?;
    let context = Context {
        control: RefCell::new(|_| Control::Continue),
        progress: Cell::new(Progress::default()),
        budget: RefCell::new(Budget {
            used: 0,
            limit: policy.max_retained_bytes,
        }),
    };
    let mut extractor = Extractor::new(path, policy, limits, &context, &settings)?;
    let file = File::open(path)?;
    Ok(extractor
        .extract_one(
            &file,
            Path::new(""),
            false,
            &wire(input)?,
            policy.max_metadata_bytes,
        )?
        .wire)
}

#[test]
fn builtin_html_title_enriches_a_full_metadata_container() -> Result<(), Box<dyn StdError>> {
    let directory = Directory::new()?;
    let path = directory.0.join("page.html");
    fs::write(&path, b"<html><title>Shared title</title></html>")?;
    let policy = Policy {
        max_metadata_items: 2,
        ..Default::default()
    };
    for plugin in [None, Some(b"importer\0".as_slice())] {
        let title = md::Item {
            plugin,
            ..item(4, md::Format::CString, b"Shared title\0")
        };
        let output = extract(&path, &[title], policy)?;
        let values = decoded(&output, policy)?;
        assert_eq!(values.items().count(), 2); // title and the file's basename
        assert_eq!(
            values.items().find(|v| v.kind == 4),
            Some(md::Item {
                format: md::Format::Utf8,
                ..title
            })
        );
    }
    Ok(())
}

#[test]
fn builtin_html_uses_first_named_tag_and_fixed_admission_order() -> Result<(), Box<dyn StdError>> {
    let directory = Directory::new()?;
    let path = directory.0.join("page.html");
    fs::write(
        &path,
        "<!DocType HTML><meta name=subject content=last><metadata name=author content=wrong>\
         <meta name=keywords><meta name=keywords content=ignored>\
         <meta content='one > two' NAME=Description>\
         <META nAmE = 'AUTHOR' content=Éva><meta name=author content=ignored>\
         <TITLE lang=en>  日記  </Title><meta name='unfinished>",
    )?;
    for max_metadata_items in [4, 8] {
        let policy = Policy {
            max_metadata_items,
            ..Default::default()
        };
        let output = extract(&path, &[], policy)?;
        let values = decoded(&output, policy)?;
        let field = |kind| values.items().find(|item| item.kind == kind)?.text();
        assert_eq!(field(1), Some(b"text/html".as_slice()));
        assert_eq!(field(4), Some("日記".as_bytes()));
        assert_eq!(field(13), Some("Éva".as_bytes()));
        assert_eq!(
            field(46),
            (max_metadata_items == 8).then_some(b"one > two".as_slice())
        );
        assert_eq!(field(49), None);
        assert_eq!(
            field(52),
            (max_metadata_items == 8).then_some(b"last".as_slice())
        );
    }
    Ok(())
}

#[test]
fn builtin_html_keeps_byte_detection_separate_from_text_fields() -> Result<(), Box<dyn StdError>> {
    let directory = Directory::new()?;
    let path = directory.0.join("page.html");
    let policy = Policy::default();
    for input in [
        b"\xff<hTmL><title>Bad encoding</title><meta name=author content=ignored>".as_slice(),
        b"<html><title>One <b>two</b></title><meta name='broken><meta name=author content=ignored>",
        b"<html><titles>not a title</titles><title>Later</title>",
    ] {
        fs::write(&path, input)?;
        let output = extract(&path, &[], policy)?;
        let values = decoded(&output, policy)?;
        assert!(values.items().any(|item| item.text() == Some(b"text/html")));
        assert!(!values.items().any(|item| matches!(item.kind, 4 | 13)));
    }
    Ok(())
}

#[test]
fn imported_binary_identity_uses_kind_and_all_bytes_after_nul() -> Result<(), Box<dyn StdError>> {
    let directory = Directory::new()?;
    let path = directory.0.join("empty");
    fs::write(&path, [])?;
    let first = item(4, md::Format::Binary, b"prefix\0tail\0");
    let duplicate = md::Item {
        format: md::Format::CString,
        mime: Some(b"application/octet-stream\0"),
        plugin: Some(b"later\0"),
        ..first
    };
    let other_data = md::Item {
        data: b"prefix\0next\0",
        ..first
    };
    let other_kind = md::Item { kind: 46, ..first };
    let policy = Policy {
        max_metadata_items: 4,
        ..Default::default()
    };
    let output = extract(&path, &[first, duplicate, other_data, other_kind], policy)?;
    let values = decoded(&output, policy)?;
    assert_eq!(values.items().count(), 4);
    for expected in [
        md::Item {
            mime: duplicate.mime,
            ..first
        },
        other_data,
        other_kind,
    ] {
        assert!(values.items().any(|v| v == expected));
    }
    Ok(())
}

#[test]
fn filename_import_checks_the_original_payload_before_normalizing() -> Result<(), Box<dyn StdError>>
{
    let raw = item(180, md::Format::CString, b"a\\b\0tail\\\0");
    let normalized = md::Item {
        data: b"a/b\0tail\\\0",
        ..raw
    };
    let enriched = md::Item {
        format: md::Format::Utf8,
        ..normalized
    };
    let policy = Policy {
        max_metadata_items: 2,
        ..Default::default()
    };
    let mut values = Values::new(policy)?;
    values.insert(raw)?;
    values.insert(raw)?;
    values.insert(enriched)?;
    assert!(matches!(values.insert(raw), Err(Error::Limit)));
    assert_eq!(
        encode_values(values.items(), policy)?,
        wire(&[enriched, normalized])?
    );
    Ok(())
}

#[test]
fn duplicate_mime_and_format_change_together_at_the_wire_limit() -> Result<(), Box<dyn StdError>> {
    let original = item(4, md::Format::CString, b"title\0");
    let update = md::Item {
        format: md::Format::Utf8,
        plugin: Some(b"later\0"),
        mime: Some(b"text/plain\0"),
        ..original
    };
    let enriched = md::Item {
        plugin: None,
        ..update
    };
    let exact = wire(&[enriched])?.len();
    for max_metadata_bytes in [exact - 1, exact] {
        let policy = Policy {
            max_metadata_bytes,
            ..Default::default()
        };
        let mut values = Values::new(policy)?;
        values.insert(original)?;
        let result = values.insert(update);
        let expected = if max_metadata_bytes == exact {
            result?;
            enriched
        } else {
            assert!(matches!(result, Err(Error::Limit)));
            original
        };
        assert_eq!(encode_values(values.items(), policy)?, wire(&[expected])?);
    }
    Ok(())
}

#[test]
fn builtin_icc_adds_only_the_missing_mime_at_the_wire_limit() -> Result<(), Box<dyn StdError>> {
    let directory = Directory::new()?;
    let path = directory.0.join("color.webp");
    let profile = formats::icc::fixture();
    let mut webp = b"RIFF\0\0\0\0WEBPVP8X\x0a\0\0\0\x20\0\0\0\0\0\0\0\0\0ICCP".to_vec();
    webp.extend_from_slice(&u32::try_from(profile.len())?.to_le_bytes());
    webp.extend_from_slice(&profile);
    webp.extend_from_slice(b"VP8L\x05\0\0\0\x2f\0\0\0\0\0");
    let riff_length = u32::try_from(webp.len() - 8)?;
    webp[4..8].copy_from_slice(&riff_length.to_le_bytes());
    fs::write(&path, webp)?;
    let original = md::Item {
        plugin: Some(b"profile-reader\0"),
        ..item(formats::icc::KIND, md::Format::Binary, &profile)
    };
    let file = md::Item {
        plugin: Some(b"<libgnunetfs>\0"),
        mime: Some(b"text/plain\0"),
        ..item(180, md::Format::Utf8, b"color.webp\0")
    };
    let enriched = md::Item {
        mime: Some(formats::icc::MIME),
        ..original
    };
    let exact = wire(&[file, enriched])?.len();
    for max_metadata_bytes in [exact - 1, exact] {
        let policy = Policy {
            max_metadata_items: 2,
            max_metadata_bytes,
            ..Default::default()
        };
        let output = extract(&path, &[original], policy)?;
        let expected = if max_metadata_bytes == exact {
            enriched
        } else {
            original
        };
        assert_eq!(output, wire(&[file, expected])?);
    }
    Ok(())
}

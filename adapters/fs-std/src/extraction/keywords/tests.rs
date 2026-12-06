//! Source-only cases for standard metadata query labels; not native acceptance.
use super::super::{Error, Policy, Value, encode_values, md};
use super::{Labels, terms};
fn check(value: bool) -> Result<(), Error> {
    if value { Ok(()) } else { Err(Error::Binding) }
}
fn selected(text: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let p = Policy::default();
    let mut data = text.to_vec();
    data.push(0);
    let values = [Value {
        kind: 180,
        format: md::Format::Utf8,
        data,
        plugin: Some(b"<gnunet-rs-auto>\0".to_vec()),
        mime: None,
    }];
    let wire = encode_values(&values, p)?;
    terms(&wire, p)
}
#[test]
fn filename_token_case_and_bracket_phrase_are_distinct_query_keys() -> Result<(), Error> {
    let words = selected(b"MyVacation (Jane Doe).mp4")?;
    for required in [
        b"MyVacation".as_slice(),
        b"myvacation",
        b"Jane Doe",
        b"jane doe",
        b"Jane",
        b"jane",
    ] {
        check(words.iter().any(|term| term == required))?;
    }
    Ok(())
}
#[test]
fn canonical_decomposition_and_contextual_lowercase_are_real_labels() -> Result<(), Error> {
    let words = selected("RÉSUMÉ ΟΔΟΣ.txt".as_bytes())?;
    check(
        words
            .iter()
            .any(|term| term == "re\u{301}sume\u{301}".as_bytes()),
    )?;
    check(words.iter().any(|term| term == "οδος".as_bytes()))
}
#[test]
fn normalization_capacity_rejects_instead_of_dropping_the_required_key() -> Result<(), Error> {
    let p = Policy {
        max_keyword_bytes: 4,
        ..Policy::default()
    };
    check(matches!(
        Labels {
            terms: Vec::new(),
            policy: p
        }
        .original_and_normalized("İab".as_bytes()),
        Err(Error::Limit)
    ))
}

fn records(entries: &[(u32, &[u8])]) -> Result<Vec<Vec<u8>>, Error> {
    let p = Policy::default();
    let values: Vec<_> = entries
        .iter()
        .map(|&(kind, data)| {
            let mut data = data.to_vec();
            data.push(0);
            Value {
                kind,
                format: md::Format::Utf8,
                data,
                plugin: None,
                mime: None,
            }
        })
        .collect();
    terms(&encode_values(&values, p)?, p)
}

#[test]
fn metadata_values_precede_tokens_from_only_the_first_basename() -> Result<(), Error> {
    let labels = records(&[
        (4, b"Blue Moon"),
        (180, b"Short.Name"),
        (180, b"Archive/First (RED FOX).pdf"),
        (1, b"image/png"),
    ])?;
    let expected: &[&[u8]] = &[
        b"Archive/First (RED FOX).pdf",
        b"archive/first (red fox).pdf",
        b"Short.Name",
        b"short.name",
        b"Blue Moon",
        b"blue moon",
        b"mimetype:image",
        b"image/png",
        b"First",
        b"first",
        b"RED",
        b"red",
        b"FOX",
        b"fox",
        b"pdf",
        b"RED FOX",
        b"red fox",
    ];
    assert_eq!(labels, expected);
    Ok(())
}

#[test]
fn mime_families_follow_the_reference_text_and_slash_checks() -> Result<(), Error> {
    let labels = records(&[
        (1, b"/abc"),
        (1, b"a/"),
        (1, b"ABC\0/slash"),
        (1, b"IMAGE/PNG"),
    ])?;
    let expected: &[&[u8]] = &[
        b"mimetype:ABC",
        b"ABC",
        b"abc",
        b"mimetype:IMAGE",
        b"IMAGE/PNG",
        b"image/png",
        b"/abc",
    ];
    assert_eq!(labels, expected);
    Ok(())
}

#[test]
fn malformed_text_keeps_the_original_bytes_after_three_valid_characters() -> Result<(), Error> {
    assert_eq!(records(&[(4, b"Abc\xff"), (4, b"Ab\xffc")])?, [b"Abc\xff"]);
    assert_eq!(
        records(&[(4, "🌍🌏🌎".as_bytes()), (4, "🌍🌏".as_bytes())])?,
        ["🌍🌏🌎".as_bytes()]
    );
    Ok(())
}

#[test]
fn automatic_values_keep_literal_quotes_and_optional_leading_plus() -> Result<(), Error> {
    let labels = records(&[(4, b"+Quoted \"TITLE\"")])?;
    assert_eq!(labels, [b"+Quoted \"TITLE\"", b"+quoted \"title\""]);
    Ok(())
}

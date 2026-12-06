use super::{
    super::{IMAGE_QUALITY, tests::exif_with_photo},
    lens,
};
use crate::extraction::formats::{
    camera::FOCAL_LENGTH,
    tiff::{reader::ByteOrder, visit_exif},
};
use std::convert::Infallible;

const KEYS: [Record<'static>; 2] = [(0x001d, 2, 8, b"3001006\0"), (0x00a7, 4, 1, b"\0\0\0\x02")];

#[test]
fn external_quality_cannot_borrow_an_inline_value_from_the_directory() {
    let mut note = make_note(
        ByteOrder::Big,
        &[(0x0004, 2, 5, b"FINE\0"), (0x001d, 2, 4, b"FAKE")],
    );
    assert_eq!(visit(&exif_file(&note, &[]), IMAGE_QUALITY), ["FINE"]);
    // At offset 30 the next row's inline bytes and first link byte spell FAKE\0.
    note[28..32].copy_from_slice(&30_u32.to_be_bytes());
    assert!(visit(&exif_file(&note, &[]), IMAGE_QUALITY).is_empty());
}

#[test]
fn lens_data_fills_focal_length_without_replacing_exif() {
    // ExifTool's public NikonD2Hs.jpg records 50.4 mm here and 50 mm in EXIF.
    let encrypted = b"0201\xcb\xca\xb0\x32\xb6\xac\xa8\xab\xcd\x70\x2e\xbb\xa7\xf0\x20\xa7\x42\x0a\x5d\xed\x7f\xee\x30\x45\x2d\xe8\x76";
    let record = (lens::TAG, 7, encrypted.len(), encrypted.as_slice());
    let fields = [record, KEYS[0], KEYS[1]];
    let focal = |fields: &[Record<'_>], photo: &[[u8; 12]]| {
        project(ByteOrder::Big, fields, photo, FOCAL_LENGTH)
    };
    assert_eq!(focal(&fields, &[]), ["50.4 mm"]);
    assert!(focal(&fields[..2], &[]).is_empty());
    assert!(focal(&[record, record, KEYS[0], KEYS[1]], &[]).is_empty());

    let plain = b"0101\0\0\0\0\0\0\x50";
    assert_eq!(
        focal(&[(lens::TAG, 7, plain.len(), plain)], &[]),
        ["50.4 mm"]
    );
    assert!(focal(&[(lens::TAG, 7, plain.len() - 1, plain)], &[]).is_empty());

    // Store the standard EXIF focal length as an external unsigned rational.
    let note = make_note(ByteOrder::Big, &fields);
    let mut photo_row = [0x92, 0x0a, 0, 5, 0, 0, 0, 1, 0, 0, 0, 0];
    let offset = exif_file(&note, &[photo_row]).len().next_multiple_of(2);
    photo_row[8..].copy_from_slice(&(offset as u32).to_be_bytes());
    let mut file = exif_file(&note, &[photo_row]);
    file.resize(offset, 0);
    file.extend_from_slice(b"\0\0\0\x32\0\0\0\x01");
    assert_eq!(visit(&file, FOCAL_LENGTH), ["50.0 mm"]);
}

#[test]
fn z_lens_focal_length_uses_its_little_endian_word_and_keeps_legacy_fallback() {
    // Both regions are populated with different focal lengths under one key.
    let mut encrypted = *b"0801\xe9\xdc\xa2\x3b\xa7\xe6\xf8\xdd\xc5\x20\x7e\xaf\xb3\x8a\x34\xb1\
        \x01\x24\x1a\xe3\x7f\xee\x30\x45\x2d\xe8\x76\xd7\x0b\x12\xec\x99\
        \x19\x6c\x92\x8b\x57\xf6\x68\xad\xc5\xb0\x6e\xff\x6e\x9a\xa4\x81\
        \x31\xb4\x0a\x33\x2f\xfe\xa0\x15\x95\x78\x66\x27";
    let focal = |bytes: &[u8]| {
        project(
            ByteOrder::Big,
            &[(lens::TAG, 7, bytes.len(), bytes), KEYS[0], KEYS[1]],
            &[],
            FOCAL_LENGTH,
        )
    };
    assert_eq!(focal(&encrypted), ["200.0 mm"]);
    encrypted[0x30] ^= 13;
    encrypted[0x3c] ^= 200;
    assert_eq!(focal(&encrypted), ["50.4 mm"]);
}

pub(super) type Record<'a> = (u16, u16, usize, &'a [u8]);

pub(super) fn project(
    order: ByteOrder,
    fields: &[Record<'_>],
    photo: &[[u8; 12]],
    kind: u32,
) -> Vec<String> {
    let note = make_note(order, fields);
    visit(&exif_file(&note, photo), kind)
}

fn exif_file(note: &[u8], photo: &[[u8; 12]]) -> Vec<u8> {
    exif_with_photo(b"NIKON CORPORATION\0", None, note, photo)
}

fn visit(file: &[u8], kind: u32) -> Vec<String> {
    let mut projected = Vec::new();
    let result = visit_exif(file, 128, &mut |field, bytes| {
        if field == kind {
            projected.push(String::from_utf8_lossy(bytes).into_owned());
        }
        Ok::<_, Infallible>(())
    });
    assert_eq!(result, Ok(()));
    projected
}

fn make_note(order: ByteOrder, fields: &[Record<'_>]) -> Vec<u8> {
    let mut note = b"Nikon\0\x02\x10\0\0".to_vec();
    let short = |value: u16| match order {
        ByteOrder::Big => value.to_be_bytes(),
        ByteOrder::Little => value.to_le_bytes(),
    };
    let long = |value: u32| match order {
        ByteOrder::Big => value.to_be_bytes(),
        ByteOrder::Little => value.to_le_bytes(),
    };
    note.extend(match order {
        ByteOrder::Big => b"MM",
        ByteOrder::Little => b"II",
    });
    note.extend(short(42));
    note.extend(long(8));
    note.extend(short(fields.len() as u16));
    let values_at = 8 + 2 + 12 * fields.len() + 4;
    let mut values = Vec::new();
    for &(tag, kind, count, bytes) in fields {
        note.extend(short(tag));
        note.extend(short(kind));
        note.extend(long(count as u32));
        if bytes.len() <= 4 {
            let mut inline = [0; 4];
            inline[..bytes.len()].copy_from_slice(bytes);
            note.extend(inline);
        } else {
            note.extend(long((values_at + values.len()) as u32));
            values.extend_from_slice(bytes);
        }
    }
    note.extend(long(0));
    note.extend(values);
    note
}

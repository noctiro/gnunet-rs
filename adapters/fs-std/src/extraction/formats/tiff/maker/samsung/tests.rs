use super::{
    super::tests::exif_with_photo, DEVICE_TYPE, EXPOSURE_BIAS, EXPOSURE_TIME, F_NUMBER,
    FIRMWARE_NAME, FOCAL_LENGTH_35MM_TAG, ISO, MODEL_ID, RAW_VERSION, camera,
};
use crate::extraction::formats::tiff::visit_exif;
use std::convert::Infallible;

#[test]
fn paired_rationals_use_the_first_value_and_require_the_full_note_extent() {
    const FIRMWARE_AT: u32 = 2 + 6 * 12 + 4;
    const EXPOSURE_AT: u32 = FIRMWARE_AT + 30;
    const APERTURE_AT: u32 = EXPOSURE_AT + 16;
    let mut note = 6_u16.to_be_bytes().to_vec();
    for (tag, kind, count, value) in [
        (1, 7, 4, u32::from_be_bytes(*b"0100")),
        (2, 4, 1, 0x2000),
        (3, 4, 1, 0x0100_101c),
        (FIRMWARE_NAME, 2, 30, FIRMWARE_AT),
        (EXPOSURE_TIME, 5, 2, EXPOSURE_AT),
        (F_NUMBER, 5, 2, APERTURE_AT),
    ] {
        note.extend_from_slice(&row(tag, kind, count, value));
    }
    note.extend_from_slice(&[0; 4]);
    note.extend_from_slice(b"NX10_FW_X_F1110111");
    note.resize(EXPOSURE_AT as usize, 0);
    note.extend(
        [1_u32, 320, 1, 640, 63, 10, 8, 1]
            .into_iter()
            .flat_map(u32::to_be_bytes),
    );

    assert_eq!(
        project(&note, note.len()),
        [
            (camera::EXPOSURE, b"1/320 s".to_vec()),
            (camera::APERTURE, b"F6.3".to_vec())
        ]
    );
    // The parent TIFF still contains both values, but the second aperture
    // rational is outside the declared MakerNote. Its row must be ignored.
    assert_eq!(
        project(&note, note.len() - 8),
        [(camera::EXPOSURE, b"1/320 s".to_vec())]
    );
}

#[test]
fn qualified_samsung_profiles_use_their_own_units_and_version() {
    for (model, firmware, value, focal, time, aperture) in [
        (b"NX1\0".as_slice(), b"1.01", 240, "24.0 mm", 100, 80),
        (b"EK-GN120\0", b"0.01", 48, "48.0 mm", 250, 50),
        (b"NX30\0", b"1.20", 49, "49.0 mm", 2500, 21),
        (b"NX2000\0", b"1.18", 64, "64.0 mm", 60, 51),
    ] {
        let note = nx_note(firmware, 100, value, time, aperture);
        let expected_time = format!("1/{time} s");
        let expected_aperture = format!("F{}", f64::from(aperture) / 10.0);
        assert_eq!(
            capture(model, &note, &[]),
            [
                (camera::ISO_SPEED, "100".into()),
                (camera::FOCAL_LENGTH_35MM, focal.into()),
                (camera::EXPOSURE_BIAS, "0 EV".into()),
                (camera::EXPOSURE, expected_time.clone()),
                (camera::APERTURE, expected_aperture.clone()),
            ]
        );
        for unqualified in [
            nx_note(b"invalid", 100, value, time, aperture),
            nx_note(firmware, 101, value, time, aperture),
        ] {
            assert_eq!(
                capture(model, &unqualified, &[]),
                [(camera::ISO_SPEED, "100".into())]
            );
        }
        assert_eq!(
            capture(
                model,
                &note,
                &[row(0xa405, 3, 1, 46 << 16), row(0x8827, 3, 1, 200 << 16)]
            ),
            [
                (camera::FOCAL_LENGTH_35MM, "46.0 mm".into()),
                (camera::ISO_SPEED, "200".into()),
                (camera::EXPOSURE_BIAS, "0 EV".into()),
                (camera::EXPOSURE, expected_time),
                (camera::APERTURE, expected_aperture),
            ]
        );
    }
}

#[test]
fn nxf_profiles_read_overlapping_pairs_in_their_own_units() {
    // The public SRW samples store overlapping pairs in little-endian order.
    const FIRMWARE_AT: u32 = 2 + 10 * 12 + 4;
    const BIAS_AT: u32 = FIRMWARE_AT + 30;
    for (model, firmware, iso, focal, equivalent, time, aperture) in [
        (
            b"NX3000\0".as_slice(),
            b"NXF1_01.00\0",
            800,
            70,
            "70.0 mm",
            76,
            57,
        ),
        (b"NX3300\0", b"NXF1_01.00\0", 100, 770, "77.0 mm", 31, 59),
        (b"NX mini\0", b"NXF1_01.10\0", 1000, 240, "24.0 mm", 35, 34),
    ] {
        let mut note = 10_u16.to_le_bytes().to_vec();
        let version = u32::from_le_bytes(*b"0100");
        let rows: [(u16, u16, u32, u32); 10] = [
            (1, 7, 4, version),
            (DEVICE_TYPE, 4, 1, 0x1000),
            (MODEL_ID, 4, 1, 0x0300_0000),
            (RAW_VERSION, 7, 4, version),
            (FIRMWARE_NAME, 2, 30, FIRMWARE_AT),
            (EXPOSURE_BIAS, 10, 2, BIAS_AT),
            (ISO, 4, 1, iso),
            (EXPOSURE_TIME, 5, 2, BIAS_AT + 8),
            (F_NUMBER, 5, 2, BIAS_AT + 16),
            (FOCAL_LENGTH_35MM_TAG, 4, 1, focal),
        ];
        for (tag, kind, count, value) in rows {
            note.extend(tag.to_le_bytes());
            note.extend(kind.to_le_bytes());
            note.extend(count.to_le_bytes());
            note.extend(value.to_le_bytes());
        }
        note.extend([0; 4]);
        note.extend(firmware);
        note.resize(BIAS_AT as usize, 0);
        note.extend(
            [0_u32, 0, 1, time, aperture, 10, 305, 72]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
        let expected = [
            (camera::ISO_SPEED, iso.to_string()),
            (camera::FOCAL_LENGTH_35MM, equivalent.into()),
            (camera::EXPOSURE, format!("1/{time} s")),
            (camera::APERTURE, format!("F{}", f64::from(aperture) / 10.0)),
        ];
        assert_eq!(capture(model, &note, &[]), expected);
        assert_eq!(capture(model, &note[..note.len() - 1], &[]), expected[..3]);
        note[2 + 3 * 12 + 8] = b'2';
        assert_eq!(capture(model, &note, &[]), expected[..1]);
    }
}

fn nx_note(firmware: &[u8], version: u32, focal: u32, time: u32, aperture: u32) -> Vec<u8> {
    const VERSION_AT: u32 = 2 + 10 * 12 + 4;
    const FIRMWARE_AT: u32 = VERSION_AT + 8;
    const BIAS_AT: u32 = FIRMWARE_AT + 30;
    let mut note = 10_u16.to_be_bytes().to_vec();
    for entry in [
        row(1, 7, 4, u32::from_be_bytes(*b"0100")),
        row(DEVICE_TYPE, 4, 1, 0x2000),
        row(MODEL_ID, 4, 1, 0x0500_1038),
        row(RAW_VERSION, 5, 1, VERSION_AT),
        row(FIRMWARE_NAME, 2, 30, FIRMWARE_AT),
        row(EXPOSURE_BIAS, 10, 1, BIAS_AT),
        row(ISO, 4, 1, 100),
        row(EXPOSURE_TIME, 5, 1, BIAS_AT + 8),
        row(F_NUMBER, 5, 1, BIAS_AT + 16),
        row(FOCAL_LENGTH_35MM_TAG, 4, 1, focal),
    ] {
        note.extend(entry);
    }
    note.extend([0; 4]);
    note.extend([version, 100].into_iter().flat_map(u32::to_be_bytes));
    note.extend(firmware);
    note.push(0);
    note.resize(BIAS_AT as usize, 0x9d);
    note.extend(
        [0, 10, 1, time, aperture, 10]
            .into_iter()
            .flat_map(u32::to_be_bytes),
    );
    note
}

fn capture(model: &[u8], note: &[u8], standard: &[[u8; 12]]) -> Vec<(u32, String)> {
    let file = exif_with_photo(b"SAMSUNG\0", Some(model), note, standard);
    let mut fields = Vec::new();
    let result = visit_exif(&file, 128, &mut |kind, bytes| {
        if matches!(
            kind,
            camera::ISO_SPEED
                | camera::FOCAL_LENGTH_35MM
                | camera::EXPOSURE_BIAS
                | camera::EXPOSURE
                | camera::APERTURE
        ) {
            fields.push((kind, String::from_utf8_lossy(bytes).into_owned()));
        }
        Ok::<_, Infallible>(())
    });
    assert_eq!(result, Ok(()));
    fields
}

fn row(tag: u16, kind: u16, count: u32, value: u32) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..2].copy_from_slice(&tag.to_be_bytes());
    bytes[2..4].copy_from_slice(&kind.to_be_bytes());
    bytes[4..8].copy_from_slice(&count.to_be_bytes());
    bytes[8..].copy_from_slice(&value.to_be_bytes());
    bytes
}

fn project(note: &[u8], declared_len: usize) -> Vec<(u32, Vec<u8>)> {
    let mut file = b"MM\0*\0\0\0\x08\0\x03".to_vec();
    file.extend_from_slice(&row(0x010f, 2, 8, 50));
    file.extend_from_slice(&row(0x0110, 2, 5, 58));
    file.extend_from_slice(&row(0x8769, 4, 1, 64));
    file.extend_from_slice(b"\0\0\0\0SAMSUNG\0NX10\0\0\0\x01");
    file.extend_from_slice(&row(0x927c, 7, declared_len as u32, 82));
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(note);
    let mut fields = Vec::new();
    let result = visit_exif(&file, 128, &mut |kind, bytes| {
        if matches!(kind, camera::EXPOSURE | camera::APERTURE) {
            fields.push((kind, bytes.to_vec()));
        }
        Ok::<_, Infallible>(())
    });
    assert_eq!(result, Ok(()));
    fields
}

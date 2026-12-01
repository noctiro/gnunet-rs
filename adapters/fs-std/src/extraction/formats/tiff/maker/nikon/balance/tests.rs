use super::super::{
    WHITE_BALANCE,
    tests::{Record, project as project_note},
};
use super::{
    ByteOrder, COLOR_BALANCE, NRW_DATA, PRESET_BYTES, PresetReference, Rational,
    WHITE_BALANCE_RED_BLUE,
};

mod samples;

#[test]
fn legacy_red_blue_ratios_use_exact_common_green_and_yield_to_color_balance() {
    for order in [ByteOrder::Big, ByteOrder::Little] {
        let mut ratios = [9_u32, 4, 3, 2, 0, 0, 0, 0]
            .into_iter()
            .flat_map(|value| match order {
                ByteOrder::Big => value.to_be_bytes(),
                ByteOrder::Little => value.to_le_bytes(),
            })
            .collect::<Vec<_>>();
        let direct = (WHITE_BALANCE_RED_BLUE, 5, 4, ratios.as_slice());
        assert_eq!(
            project_fields(order, &[direct]),
            ["Auto", "As-shot RGB gains 9:4:6"]
        );

        let mut versioned = b"0102\0\0\0\0\0\0".to_vec();
        for gain in [512_u16, 256, 256, 480] {
            versioned.extend(match order {
                ByteOrder::Big => gain.to_be_bytes(),
                ByteOrder::Little => gain.to_le_bytes(),
            });
        }
        let full = (COLOR_BALANCE, 7, versioned.len(), versioned.as_slice());
        assert_eq!(
            project_fields(order, &[direct, full]),
            ["Auto", "As-shot RGB gains 512:256:480"]
        );
        ratios[4..8].fill(0);
        assert_eq!(
            project_fields(order, &[(WHITE_BALANCE_RED_BLUE, 5, 4, &ratios)]),
            ["Auto"]
        );
    }
}

#[test]
fn versioned_balance_maps_channels_in_the_note_byte_order() {
    for (version, offset, order, words, text) in [
        (
            b"0100",
            72,
            ByteOrder::Big,
            [370, 410, 256, 258],
            "As-shot RGGB gains 370:256:258:410",
        ),
        (
            b"0102",
            10,
            ByteOrder::Little,
            [512, 256, 256, 480],
            "As-shot RGB gains 512:256:480",
        ),
        // First values from ExifTool's public NikonD70.jpg and Nikon.nef.
        (
            b"0103",
            20,
            ByteOrder::Big,
            [597, 256, 361, 256],
            "As-shot RGB gains 597:256:361",
        ),
        (
            b"0103",
            20,
            ByteOrder::Little,
            [478, 265, 493, 265],
            "As-shot RGB gains 478:265:493",
        ),
    ] {
        let mut payload = version.to_vec();
        payload.resize(offset, 0);
        payload.extend(words.into_iter().flat_map(|word: u16| match order {
            ByteOrder::Big => word.to_be_bytes(),
            ByteOrder::Little => word.to_le_bytes(),
        }));
        assert_eq!(
            project(COLOR_BALANCE, order, &payload, payload.len()),
            ["Auto", text]
        );
        assert_eq!(
            project(COLOR_BALANCE, order, &payload, payload.len() - 1),
            ["Auto"]
        );
    }
}

#[test]
fn coolpix_fixed_point_and_versioned_nrw_use_their_own_units() {
    let mut fixed = [0; 2560];
    fixed[0x4e0..0x4e4].copy_from_slice(&[1, 224, 1, 128]);
    assert_eq!(
        project(NRW_DATA, ByteOrder::Little, &fixed, fixed.len()),
        ["Auto", "As-shot RGB gains 480:256:384"]
    );
    for (version, offset) in [(b"NRW 0100", 0x13e8), (b"NRW 0104", 0x38)] {
        let mut payload = version.to_vec();
        payload.resize(offset, 0);
        payload.extend(
            [320_u32, 260, 256, 237]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
        assert_eq!(
            project(NRW_DATA, ByteOrder::Little, &payload, payload.len()),
            ["Auto", "As-shot RGGB gains 640:260:256:474"]
        );
        payload[offset..offset + 4].fill(0);
        assert_eq!(
            project(NRW_DATA, ByteOrder::Little, &payload, payload.len()),
            ["Auto"]
        );
    }
}

#[test]
fn encrypted_balance_reads_the_versioned_gains_in_both_byte_orders() {
    for (version, at, order, serial, shutter, encrypted, expected) in [
        // ExifTool NikonD2Hs.jpg and Nikon_5.out at 3d7a053.
        (
            b"0206",
            290,
            ByteOrder::Big,
            b"3001006\0".as_slice(),
            2_u32.to_be_bytes(),
            [0xfa, 0xef, 0x94, 0x20, 0x7f, 0xaf, 0xb1, 0x93],
            "As-shot RGB gains 562:256:537",
        ),
        (
            b"0205",
            18,
            ByteOrder::Little,
            b"D50\0".as_slice(),
            256_u32.to_le_bytes(),
            [0x23, 0xc6, 0x54, 0xd2, 0x40, 0x9f, 0x0a, 0x24],
            "As-shot RGGB gains 512:256:257:480",
        ),
        (
            b"0207",
            290,
            ByteOrder::Big,
            b"       \0".as_slice(),
            23_u32.to_be_bytes(),
            [0x36, 0xdf, 0xa6, 0x8d, 0x8f, 0xad, 0xe8, 0xcc],
            "As-shot RGGB gains 512:257:256:398",
        ),
        (
            b"0211",
            300,
            ByteOrder::Little,
            b"7896\0".as_slice(),
            0x9a1234_u32.to_le_bytes(),
            [0xce, 0x06, 0x8b, 0x56, 0x8a, 0xc4, 0x69, 0x5b],
            "As-shot RGGB gains 514:256:258:482",
        ),
        (
            b"0224",
            128,
            ByteOrder::Little,
            b"1002\0".as_slice(),
            0x01020304_u32.to_le_bytes(),
            [0xbb, 0x08, 0x06, 0xd0, 0x70, 0xe5, 0xba, 0x42],
            "As-shot RGGB gains 600:258:257:400",
        ),
    ] {
        let mut payload = version.to_vec();
        payload.resize(at, 0);
        payload.extend(encrypted);
        let keys = [
            (0x001d, 2, serial.len(), serial),
            (0x00a7, 4, 1, shutter.as_slice()),
        ];
        assert_eq!(
            project_fields(
                order,
                &[
                    (COLOR_BALANCE, 7, payload.len(), &payload),
                    keys[0],
                    keys[1]
                ],
            ),
            ["Auto", expected],
            "version {version:?}"
        );
    }
}

#[test]
fn encrypted_balance_omits_gains_without_unambiguous_local_keys() {
    let mut payload = b"0206".to_vec();
    payload.resize(290, 0);
    payload.extend([0xfa, 0xef, 0x94, 0x20, 0x7f, 0xaf, 0xb1, 0x93]);
    let balance = (COLOR_BALANCE, 7, payload.len(), payload.as_slice());
    let serial = (0x001d, 2, 8, b"3001006\0".as_slice());
    let shutter = (0x00a7, 4, 1, b"\0\0\0\x02".as_slice());
    let malformed_serial = (0x001d, 2, 0, b"".as_slice());
    for fields in [
        vec![balance, shutter],
        vec![balance, serial],
        vec![balance, serial, shutter, shutter],
        vec![balance, serial, malformed_serial, shutter],
        vec![balance, malformed_serial, serial, shutter],
        vec![balance, (0x001d, 2, 8, b"3001006 "), shutter],
        vec![balance, (0x001d, 2, 8, b"00\0junk!"), shutter],
        vec![balance, serial, (0x00a7, 3, 1, b"\0\x02")],
        vec![
            (COLOR_BALANCE, 7, payload.len() - 1, &payload),
            serial,
            shutter,
        ],
    ] {
        assert_eq!(project_fields(ByteOrder::Big, &fields), ["Auto"]);
    }
}

#[test]
fn different_presets_at_the_same_distance_do_not_select_arbitrarily() -> Result<(), &'static str> {
    let ratio = Rational::new(1 << 9, 1 << 9).ok_or("invalid fixture ratio")?;
    let reference = || PresetReference::from_ratios([ratio; 2]).ok_or("invalid fixture reference");
    let first = [2047, 2048, 2048, 2048];
    let second = [2049, 2048, 2048, 2048];
    let exact = [2048; 4];
    let encode = |presets: [[u16; 4]; 3]| -> [u8; PRESET_BYTES] {
        let mut bytes = [0; PRESET_BYTES];
        for (word, encoded) in presets
            .into_iter()
            .flatten()
            .zip(bytes.as_chunks_mut::<2>().0)
        {
            *encoded = word.to_le_bytes();
        }
        bytes
    };
    let tied = encode([first, second, [0; 4]]);
    if reference()?.select(&tied, ByteOrder::Little).is_some() {
        return Err("equal-distance presets should be ambiguous");
    }
    let unique = encode([first, second, exact]);
    let gains = reference()?
        .select(&unique, ByteOrder::Little)
        .ok_or("missing uniquely nearest preset")?;
    if gains.to_string() != "As-shot RGB gains 2048:2048:2048" {
        return Err("wrong uniquely nearest preset gains");
    }
    Ok(())
}

fn project(tag: u16, order: ByteOrder, payload: &[u8], declared: usize) -> Vec<String> {
    project_fields(order, &[(tag, 7, declared, payload)])
}

fn project_fields(order: ByteOrder, fields: &[Record<'_>]) -> Vec<String> {
    let auto_white_balance = [0xa4, 0x03, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0];
    project_note(order, fields, &[auto_white_balance], WHITE_BALANCE)
}

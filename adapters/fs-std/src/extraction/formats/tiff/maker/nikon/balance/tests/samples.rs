use super::{ByteOrder, COLOR_BALANCE, Record, WHITE_BALANCE_RED_BLUE, project_fields};

#[test]
fn sample_color_balance_quartets_and_fixed_point_pairs_do_not_require_direct_ratios() {
    // Raw sample IDs from raw.pixls.us. The abbreviated serials retain only
    // the eight bits used by the MakerNote mask.
    for (sample, version, len, at, order, fragment, key, expected) in [
        (
            1691,
            b"0218",
            584,
            124,
            ByteOrder::Little,
            b"\x3d\x5b\x25\x41\x99\xc1\x56\xd0".as_slice(),
            Some((b"92\0".as_slice(), [0x82, 0x6f, 0, 0])),
            "As-shot RGB gains 633:256:406",
        ),
        (
            888,
            b"0220",
            816,
            288,
            ByteOrder::Big,
            b"\x03\x17\x1c\xc9\xfd\xba\x9e\x5a",
            Some((b"65\0", [0, 0, 0x24, 0xf3])),
            "As-shot RGB gains 477:256:367",
        ),
        (
            2238,
            b"0601",
            608,
            288,
            ByteOrder::Big,
            b"\x96\xa8\xf7\x79\x48\x3e\x91\x0f",
            Some((b"15\0", [0, 0, 0, 0x0a])),
            "As-shot RGB gains 504:256:368",
        ),
        (
            1017,
            b"0400",
            752,
            736,
            ByteOrder::Little,
            b"\xaa\x7e\x0c\xe7",
            Some((b"128\0", [0xb1, 0, 0, 0])),
            "As-shot RGB gains 370:256:469",
        ),
        (
            1693,
            b"0401",
            584,
            124,
            ByteOrder::Little,
            b"\x26\xbc\x77\xba\x92\x6e\xb1\xe3",
            Some((b"34\0", [0x1d, 0, 0, 0])),
            "As-shot RGB gains 564:256:398",
        ),
        (
            1814,
            b"0402",
            622,
            162,
            ByteOrder::Little,
            b"\x71\x47\x67\x73\x76\x49\xf4\xca",
            Some((b"113\0", [0xca, 0, 0, 0])),
            "As-shot RGB gains 545:256:433",
        ),
        (
            1171,
            b"0403",
            630,
            164,
            ByteOrder::Little,
            b"\x0d\x43\xe2\x49\x8f\x29\x66\xd8",
            Some((b"207\0", [0x26, 0, 0, 0])),
            "As-shot RGB gains 590:256:400",
        ),
        (
            2802,
            b"0404",
            1228,
            166,
            ByteOrder::Little,
            b"\xd7\x2d\xc3\xbd\x1a\xdc\xb7\x93",
            Some((b"46\0", [0xfd, 0, 0, 0])),
            "As-shot RGB gains 727:256:434",
        ),
        (
            5922,
            b"0404",
            1228,
            166,
            ByteOrder::Little,
            b"\xbf\x97\xc9\x0b\x58\xb2\xa0\x91",
            Some((b"3\0", [0xd1, 0, 0, 0])),
            "As-shot RGB gains 721:256:443",
        ),
        (
            5495,
            b"0500",
            256,
            4,
            ByteOrder::Little,
            b"\x00\x01\xee\x01\x8e\x01\x00\x01",
            None,
            "As-shot RGB gains 494:256:398",
        ),
        (
            912,
            b"0502",
            256,
            4,
            ByteOrder::Little,
            b"\x00\x01\xcf\x01\xbe\x01\x00\x01",
            None,
            "As-shot RGB gains 463:256:446",
        ),
        (
            5146,
            b"0803",
            166,
            40,
            ByteOrder::Little,
            b"\x0b\xc1\xa2\x49",
            Some((b"142\0", [0x12, 0, 0, 0])),
            "As-shot RGB gains 3504:2048:3160",
        ),
        (
            6617,
            b"0803",
            166,
            40,
            ByteOrder::Little,
            b"\x2e\x1e\xbf\x1c",
            Some((b"231\0", [5, 0x0a, 0, 0])),
            "As-shot RGB gains 3908:2048:3148",
        ),
    ] {
        let bytes = payload(version, len, at, fragment);
        let mut fields = vec![(COLOR_BALANCE, 7, len, bytes.as_slice())];
        if let Some((serial, shutter)) = &key {
            fields.extend(keys(serial, shutter));
        }
        assert_eq!(
            project_fields(order, &fields),
            ["Auto", expected],
            "sample {sample}"
        );
        fields[0].2 -= 1;
        assert_eq!(project_fields(order, &fields), ["Auto"], "sample {sample}");
    }
}

#[test]
fn d850_color_balance_reads_as_shot_gains_across_white_balance_modes() {
    // raw.pixls.us 1835 (Sunny) and Photography Blog D850 samples 10
    // (4900 K) and 28 (Auto0). The fixtures omit the separate ratio record.
    for (fragment, serial, shutter, expected) in [
        (
            b"\x6a\x34\xad\xb4\x50\x89\x47\xa2\x92\x1f\x31\xe0\x25\xf6\x6b\x6e",
            b"22\0".as_slice(),
            [0xc4, 1, 0, 0],
            "As-shot RGB gains 3892:2048:2817",
        ),
        (
            b"\xcc\x29\x84\x95\x59\xd8\xfa\xd7\x67\xa2\xa0\x49\xf7\xb8\x76\xeb",
            b"149\0",
            [0x90, 1, 0, 0],
            "As-shot RGB gains 4023:2048:3154",
        ),
        (
            b"\x9d\x2d\x63\x90\xc4\xf7\x41\x8a\xda\x39\x8f\xf4\xb5\xd8\x4d\xce",
            b"153\0",
            [0x7c, 0, 0, 0],
            "As-shot RGB gains 4227:2048:3029",
        ),
    ] {
        let balance = payload(b"0227", 2480, 204, fragment);
        let [serial, shutter] = keys(serial, &shutter);
        let color = (COLOR_BALANCE, 7, balance.len(), balance.as_slice());
        let wrong_length = (COLOR_BALANCE, 7, balance.len() - 1, balance.as_slice());
        assert_eq!(
            project_fields(ByteOrder::Little, &[color, serial, shutter]),
            ["Auto", expected]
        );
        assert_eq!(
            project_fields(ByteOrder::Little, &[wrong_length, serial, shutter]),
            ["Auto"]
        );
    }
}

#[test]
fn j5_as_shot_gains_use_the_same_field_in_auto_and_manual_light() {
    // raw.pixls.us #1883 (AUTO) and Commons' Fukusaki-Sumiyoshi-jinja-05.jpg
    // (CLOUDY, CC0). Their direct 0x000c records independently give these gains.
    for (encrypted, serial, shutter, expected) in [
        (
            [0x04, 0x92, 0xba, 0xab, 0x5d, 0xd4, 0x91, 0x16],
            b"240\0".as_slice(),
            [0x7e, 1, 0, 0],
            "As-shot RGB gains 559:256:389",
        ),
        (
            [0xbd, 0xaa, 0xc2, 0x1b, 0xad, 0x7c, 0xce, 0xd6],
            b"88\0",
            [0x38, 0x08, 0, 0],
            "As-shot RGB gains 630:256:322",
        ),
    ] {
        let bytes = payload(b"0405", 648, 196, &encrypted);
        let color = (COLOR_BALANCE, 7, bytes.len(), bytes.as_slice());
        let [serial, shutter] = keys(serial, &shutter);
        let project = |fields: &[Record<'_>]| {
            super::project_note(ByteOrder::Little, fields, &[], super::WHITE_BALANCE)
        };
        assert_eq!(project(&[color, serial, shutter]), [expected]);

        let direct = direct_ratios(4, 5, 3);
        let ratios = (WHITE_BALANCE_RED_BLUE, 5, 4, direct.as_slice());
        assert_eq!(
            project(&[color, ratios, serial, shutter]),
            ["As-shot RGB gains 4:3:5"]
        );
        let mut mismatch = bytes.clone();
        mismatch[198] ^= 1;
        for fields in [
            vec![color, serial],
            vec![color, serial, shutter, ratios, ratios],
            vec![color, serial, shutter, (WHITE_BALANCE_RED_BLUE, 0, 0, &[])],
            vec![(COLOR_BALANCE, 7, 647, &bytes), serial, shutter],
            vec![(COLOR_BALANCE, 7, 648, &mismatch), serial, shutter],
        ] {
            assert!(project(&fields).is_empty());
        }
    }
}

#[test]
fn sample_presets_confirm_the_same_shot_gains_or_keep_the_direct_ratios() {
    // raw.pixls.us D500 (2504), D7500 (1531), D780 (3825),
    // Z 7 II (4213) and Z 6 II (4160).
    for (version, len, at, fragment, serial, shutter, [red, blue, unity], expected) in [
        (
            b"0225",
            2456,
            10,
            b"\x41\x02\xb8\x41\x93\x28\x72\xaf\xaa\xde\xbc\x9d\
              \x53\x0c\x96\x1b\x15\xda\x00\x29\x2e\x10\xfa\xb7",
            b"85\0".as_slice(),
            [0x7f, 0x4e, 0, 0],
            [4625, 3664, 2048],
            "As-shot RGB gains 4624:2048:3664",
        ),
        (
            b"0226",
            2468,
            10,
            b"\x8b\x61\x5b\xbc\xfd\xb5\x65\x8a\x67\x1d\x7f\x68\
              \x31\x79\xa9\x46\x13\xf9\xe3\x44\xa5\x7d\x2d\x52",
            b"173\0",
            [0x0b, 0, 0, 0],
            [4728, 3203, 2048],
            "As-shot RGB gains 4727:2048:3203",
        ),
        (
            b"0228",
            3316,
            8,
            b"\xe5\xcc\xd7\x3e\x6e\xc3\x09\x84\x30\x60\xcb\x7a\
              \x03\x97\x1d\xe0\x9a\x54\xff\xe6\x47\xab\x71\x8c",
            b"216\0",
            [0x9d, 1, 0, 0],
            [858, 792, 512],
            "As-shot RGB gains 3432:2048:3169",
        ),
        (
            b"0802",
            3316,
            8,
            b"\xc5\x03\x4a\x65\x31\x6b\x34\xe3\xf1\x07\x6e\xb1\
              \xad\xf7\xf8\xdf\xed\x4b\xd2\x4d\xd9\xd3\xfc\x0b",
            b"202\0",
            [0x1b, 0, 0, 0],
            [989, 593, 512],
            "As-shot RGB gains 3958:2048:2372",
        ),
        (
            b"0802",
            3316,
            8,
            b"\x1f\x17\x21\x90\x9f\xd2\xa3\xd6\x4c\xab\x35\x3c\
              \x57\x8f\xd7\x92\x0b\x7f\x89\x18\xfc\x7b\x4b\x9e",
            b"35\0",
            [0xa5, 1, 0, 0],
            [884, 684, 512],
            "As-shot RGB gains 884:512:684",
        ),
    ] {
        let bytes = payload(version, len, at, fragment);
        let ratios = direct_ratios(red, blue, unity);
        let [serial, shutter] = keys(serial, &shutter);
        let fields = [
            (COLOR_BALANCE, 7, len, bytes.as_slice()),
            (WHITE_BALANCE_RED_BLUE, 5, 4, &ratios),
            serial,
            shutter,
        ];
        assert_eq!(
            project_fields(ByteOrder::Little, &fields),
            ["Auto", expected]
        );
    }
}

#[test]
fn z6_color_balance_uses_the_second_preset_without_a_model_name() {
    // raw.pixls.us Z 6 (3580). The first preset gives 2228:2048:4939.
    let balance = payload(
        b"0800",
        3316,
        8,
        b"\x9f\x72\x6c\x09\x72\x07\x92\xbb\xf3\xd7\xe8\x9d\
          \x1c\xc8\x6e\xaf\xa4\x09\x24\xe1\x48\x52\x0a\x53",
    );
    let ratios = direct_ratios(609, 1086, 512);
    let [serial, shutter] = keys(b"194\0", &[0xe3, 2, 0, 0]);
    let color = (COLOR_BALANCE, 7, balance.len(), balance.as_slice());
    let direct = (WHITE_BALANCE_RED_BLUE, 5, 4, ratios.as_slice());
    let project = |fields: &[_]| project_fields(ByteOrder::Little, fields);
    assert_eq!(
        project(&[color, direct, serial, shutter]),
        ["Auto", "As-shot RGB gains 2436:2048:4345"]
    );
    let wrong_length = (COLOR_BALANCE, 7, balance.len() - 1, balance.as_slice());
    for fields in [
        vec![color, direct, serial],
        vec![color, direct, serial, serial, shutter],
        vec![wrong_length, direct, serial, shutter],
    ] {
        assert_eq!(project(&fields), ["Auto", "As-shot RGB gains 609:512:1086"]);
    }
    assert_eq!(project(&[color, serial, shutter]), ["Auto"]);
    assert_eq!(project(&[color, direct, direct, serial, shutter]), ["Auto"]);
    let zero = direct_ratios(0, 1086, 512);
    assert_eq!(
        project(&[
            (WHITE_BALANCE_RED_BLUE, 5, 4, &zero),
            color,
            serial,
            shutter
        ]),
        ["Auto"]
    );
}

fn payload(version: &[u8; 4], len: usize, start: usize, fragment: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[..version.len()].copy_from_slice(version);
    bytes[start..start + fragment.len()].copy_from_slice(fragment);
    bytes
}

fn direct_ratios(red: u32, blue: u32, unity: u32) -> [u8; 32] {
    let words = [red, unity, blue, unity, 0, 0, 0, 0].map(u32::to_le_bytes);
    std::array::from_fn(|n| words[n / 4][n % 4])
}

fn keys<'a>(serial: &'a [u8], shutter: &'a [u8; 4]) -> [Record<'a>; 2] {
    [(0x001d, 2, serial.len(), serial), (0x00a7, 4, 1, shutter)]
}

//! Camera model rules for Samsung RAW MakerNotes.

use crate::extraction::formats::camera;
use std::borrow::Cow;

#[derive(Clone, Copy)]
pub(in crate::extraction::formats::tiff) enum Model {
    Unknown,
    Nx5,
    Nx10,
    Nx11,
    Nx100,
    Nx200Platform,
    NxVersion(FocalLengthScale),
    NxfVersion(FocalLengthScale),
    Wb2000,
    Ex1,
    Ex2f,
}

impl Model {
    pub(in crate::extraction::formats::tiff::maker) const MAX_BYTES: usize = 64;

    pub(in crate::extraction::formats::tiff::maker) fn from_ascii(bytes: Option<&[u8]>) -> Self {
        use FocalLengthScale::{Decimillimetre, Millimetre};
        let Some(model) = bytes
            .and_then(|bytes| bytes.split(|&byte| byte == 0).next())
            .map(<[u8]>::trim_ascii)
        else {
            return Self::Unknown;
        };
        for (name, known) in [
            (b"NX5".as_slice(), Self::Nx5),
            (b"NX10", Self::Nx10),
            (b"NX11", Self::Nx11),
            (b"NX100", Self::Nx100),
            (b"NX20", Self::Nx200Platform),
            (b"NX200", Self::Nx200Platform),
            (b"NX210", Self::Nx200Platform),
            (b"NX1000", Self::Nx200Platform),
            (b"NX1100", Self::Nx200Platform),
            (b"NX30", Self::NxVersion(Millimetre)),
            (b"NX300", Self::NxVersion(Millimetre)),
            (b"NX300M", Self::NxVersion(Millimetre)),
            (b"NX2000", Self::NxVersion(Millimetre)),
            (b"NX500", Self::NxVersion(Decimillimetre)),
            (b"NX1", Self::NxVersion(Decimillimetre)),
            (b"EK-GN120", Self::NxVersion(Millimetre)),
            (b"NX3000", Self::NxfVersion(Millimetre)),
            (b"NX3300", Self::NxfVersion(Decimillimetre)),
            (b"NX mini", Self::NxfVersion(Decimillimetre)),
            (b"WB2000", Self::Wb2000),
            (b"EX1", Self::Ex1),
            (b"EX2F", Self::Ex2f),
        ] {
            if model.eq_ignore_ascii_case(name) {
                return known;
            }
        }
        Self::Unknown
    }

    pub(super) fn raw_profile(self) -> Option<RawProfile> {
        use FocalLengthScale::{Decimillimetre, Millimetre};
        use RawVersion::{Inline0100, NotRequired, Rational100};
        let (device, ids, firmware, version, focal): (_, &'static [u64], _, _, _) = match self {
            Self::Unknown => return None,
            Self::Nx5 => (
                0x2000,
                &[0x0100_101d],
                Firmware::Dated(b"NX5_FW_X_F"),
                NotRequired,
                Some(Decimillimetre),
            ),
            Self::Nx10 => (
                0x2000,
                &[0x0100_101c, 0x0100_101d],
                Firmware::Dated(b"NX10_FW_X_F"),
                NotRequired,
                Some(Decimillimetre),
            ),
            Self::Nx11 => (
                0x2000,
                &[0x0100_1327],
                Firmware::Dated(b"NX11_FW_X_F"),
                NotRequired,
                Some(Decimillimetre),
            ),
            Self::Nx100 => (
                0x2000,
                &[0x0100_130c],
                Firmware::Dated(b"NX100_FW_X_F"),
                NotRequired,
                Some(Decimillimetre),
            ),
            Self::Nx200Platform => (
                0x2000,
                &[0x0500_0000],
                Firmware::Nx200Version,
                Rational100,
                None,
            ),
            Self::NxVersion(scale) => (
                0x2000,
                &[0x0500_1038],
                Firmware::NxVersion,
                Rational100,
                Some(scale),
            ),
            Self::NxfVersion(scale) => (
                0x1000,
                &[0x0300_0000],
                Firmware::PrefixedVersion(b"NXF1_"),
                Inline0100,
                Some(scale),
            ),
            Self::Wb2000 => (
                0x1000,
                &[0x0500_1038],
                Firmware::CompactVersion(b"FM1_"),
                Rational100,
                Some(Millimetre),
            ),
            Self::Ex1 => (
                0x1000,
                &[0x0600_1036],
                Firmware::CompactVersion(b"EX1_"),
                Rational100,
                Some(Millimetre),
            ),
            Self::Ex2f => (
                0x1000,
                &[0x0500_0000],
                Firmware::CompactVersion(b"FM1_"),
                Rational100,
                Some(Millimetre),
            ),
        };
        Some(RawProfile {
            device,
            ids,
            firmware,
            version,
            focal,
        })
    }
}

#[derive(Clone, Copy)]
pub(in crate::extraction::formats::tiff) enum FocalLengthScale {
    Millimetre,
    Decimillimetre,
}

impl FocalLengthScale {
    pub(super) fn format(self, value: u64) -> Cow<'static, str> {
        match (value, self) {
            (0, _) => Cow::Borrowed("Unknown"),
            (value, Self::Decimillimetre) => {
                Cow::Owned(format!("{}.{} mm", value / 10, value % 10))
            }
            (value, Self::Millimetre) => Cow::Owned(format!("{value}.0 mm")),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Firmware {
    Dated(&'static [u8]),
    Nx200Version,
    NxVersion,
    PrefixedVersion(&'static [u8]),
    CompactVersion(&'static [u8]),
}

impl Firmware {
    pub(super) fn accepts(self, bytes: &[u8]) -> bool {
        let digit = |value: &u8| value.is_ascii_digit();
        let Some(end) = bytes.iter().position(|&byte| byte == 0) else {
            return false;
        };
        let (name, terminator_and_padding) = bytes.split_at(end);
        let padding = &terminator_and_padding[1..];
        let prefixed_version = |prefix: &[u8]| {
            name.strip_prefix(prefix).is_some_and(|version| {
                matches!(version, [a, b, b'.', c, d] if [a, b, c, d].into_iter().all(digit))
            })
        };
        match self {
            Self::Dated(prefix) => name.strip_prefix(prefix).is_some_and(|date| {
                date.len() == 7 && date.iter().all(digit) && padding.iter().all(|&byte| byte == 0)
            }),
            Self::Nx200Version => {
                prefixed_version(b"NX200_") && padding.iter().all(|&byte| byte == 0xee)
            }
            Self::NxVersion => matches!(name, [a, b'.', b, c] if [a, b, c].into_iter().all(digit)),
            Self::PrefixedVersion(prefix) => prefixed_version(prefix),
            Self::CompactVersion(prefix) => name
                .strip_prefix(prefix)
                .is_some_and(|version| version.len() == 6 && version.iter().all(digit)),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct RawProfile {
    pub(super) device: u64,
    pub(super) ids: &'static [u64],
    pub(super) firmware: Firmware,
    pub(super) version: RawVersion,
    pub(super) focal: Option<FocalLengthScale>,
}

impl RawProfile {
    pub(super) fn accepts_bias(self, value: camera::Rational) -> bool {
        !matches!(self.firmware, Firmware::Nx200Version)
            || value.numerator != 0
            || value.denominator.get() != 1
    }
}

#[derive(Clone, Copy)]
pub(super) enum RawVersion {
    NotRequired,
    Inline0100,
    Rational100,
}

//! As-shot gains from Nikon Type 3 binary records.

use super::cipher::{Cipher, SerialFormat};
use super::{Kind, NRW_DATA, NRW_SIGNATURE, Row, Selection, Tiff};
use crate::extraction::formats::{
    camera::{AsShotGains, Rational},
    tiff::reader::ByteOrder,
};

const COLOR_BALANCE: u16 = 0x0097;
const WHITE_BALANCE_RED_BLUE: u16 = 0x000c;

pub(super) fn is_field(tag: u16) -> bool {
    matches!(tag, COLOR_BALANCE | NRW_DATA | WHITE_BALANCE_RED_BLUE)
}

pub(super) fn read<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    records: &Selection,
) -> Result<Option<AsShotGains>, E> {
    let color = if let Some(row) = records
        .unique_complete(COLOR_BALANCE)
        .filter(|row| row.kind() == Kind::Undefined)
        && let Some(layout) = note
            .read_field_range(&row, 0, 4)?
            .and_then(|version| Layout::from_version(version, row.len()))
    {
        Some((row, layout))
    } else {
        None
    };
    let order = note.byte_order();
    let (gains, ratios_read) = match color {
        Some((row, Layout::Fixed { window, encoding })) => {
            (encoding.read(window, note, row, records)?, None)
        }
        Some((row, Layout::RatiosOrSplitQ8(window))) => {
            if records.contains(WHITE_BALANCE_RED_BLUE) {
                return Ok(read_ratios(note, records)?
                    .and_then(|[red, blue]| AsShotGains::from_red_blue(red, blue)));
            }
            return Ok(window.read(note, row, records)?.and_then(|bytes| {
                // The J5 records R and B in Q8 around two 0x0200 words. The
                // separate as-shot ratios confirm this in AUTO and CLOUDY.
                let [red, 0x0200, 0x0200, blue] = short_quartet(&bytes, order) else {
                    return None;
                };
                GainScale::Q8.gains(red, blue)
            }));
        }
        Some((row, Layout::Presets(window))) => {
            let ratios = read_ratios(note, records)?;
            let gains = if let Some(reference) = ratios.and_then(PresetReference::from_ratios) {
                window
                    .read(note, row, records)?
                    .and_then(|bytes| reference.select(&bytes, order))
            } else {
                None
            };
            (gains, Some(ratios))
        }
        None => (None, None),
    };
    if gains.is_some() {
        return Ok(gains);
    }
    if let Some(row) = records
        .unique_complete(NRW_DATA)
        .filter(|row| matches!(row.kind(), Kind::Undefined | Kind::Byte))
        && let Some(gains) = coolpix_balance(note, row)?
    {
        return Ok(Some(gains));
    }
    let ratios = match ratios_read {
        Some(ratios) => ratios,
        None => read_ratios(note, records)?,
    };
    Ok(ratios.and_then(|[red, blue]| AsShotGains::from_red_blue(red, blue)))
}

#[derive(Clone, Copy)]
enum Channels {
    Rbgg,
    Rggb,
    Rgbg,
    Grbg,
}

impl Channels {
    fn gains(self, [a, b, c, d]: [u64; 4]) -> Option<AsShotGains> {
        AsShotGains::new(match self {
            Channels::Rbgg => [a, c, d, b],
            Channels::Rggb => [a, b, c, d],
            Channels::Rgbg => [a, b, d, c],
            Channels::Grbg => [b, a, d, c],
        })
    }
}

enum GainScale {
    Q8,
    Q11,
}

impl GainScale {
    const fn unity(self) -> u64 {
        match self {
            Self::Q8 => 1 << 8,
            Self::Q11 => 1 << 11,
        }
    }

    fn red_blue(self, [a, b, c, d]: [u8; 4], order: ByteOrder) -> Option<AsShotGains> {
        let [red, blue] = [[a, b], [c, d]].map(|word| u64::from(order.short(word)));
        self.gains(red, blue)
    }

    fn gains(self, red: u64, blue: u64) -> Option<AsShotGains> {
        let green = self.unity();
        AsShotGains::new([red, green, green, blue])
    }
}

const QUARTET_BYTES: usize = size_of::<[u16; 4]>();
const LONG_QUARTET_BYTES: usize = size_of::<[u32; 4]>();
const PRESET_BYTES: usize = 3 * QUARTET_BYTES;

enum Layout {
    Fixed {
        window: SampleWindow,
        encoding: Encoding,
    },
    Presets(SampleWindow),
    RatiosOrSplitQ8(SampleWindow),
}

enum Encoding {
    ShortQuartet(Channels),
    LongQuartet(Channels),
    RedBlue(GainScale),
}

impl Encoding {
    fn read<E>(
        self,
        window: SampleWindow,
        note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
        row: Row,
        records: &Selection,
    ) -> Result<Option<AsShotGains>, E> {
        let order = note.byte_order();
        Ok(match self {
            Self::ShortQuartet(channels) => window
                .read(note, row, records)?
                .and_then(|bytes| channels.gains(short_quartet(&bytes, order))),
            Self::LongQuartet(channels) => window
                .read(note, row, records)?
                .and_then(|bytes| channels.gains(long_quartet(&bytes, order))),
            Self::RedBlue(scale) => window
                .read(note, row, records)?
                .and_then(|bytes| scale.red_blue(bytes, order)),
        })
    }
}

struct Mask {
    skip: usize,
    serial: SerialFormat,
}

struct SampleWindow {
    offset: usize,
    mask: Option<Mask>,
}

impl Layout {
    fn from_version(bytes: &[u8], length: usize) -> Option<Self> {
        let plain = |offset, channels| Self::Fixed {
            window: SampleWindow { offset, mask: None },
            encoding: Encoding::ShortQuartet(channels),
        };
        let masked = |start, skip, channels, serial| Self::Fixed {
            window: SampleWindow::masked(start, skip, serial),
            encoding: Encoding::ShortQuartet(channels),
        };
        let decimal = SerialFormat::Decimal;
        // The older version offsets are documented by ExifTool. The later
        // layouts use full record sizes and gains verified against public RAW samples.
        Some(match (bytes, length) {
            (b"0100", _) => plain(72, Channels::Rbgg),
            (b"0102", _) => plain(10, Channels::Rggb),
            (b"0103", _) => plain(20, Channels::Rgbg),
            (b"0205", _) => masked(4, 14, Channels::Rggb, SerialFormat::D50),
            (b"0207", _) => masked(284, 6, Channels::Rggb, SerialFormat::D200),
            (b"0204" | b"0206" | b"0208" | b"0210", _) => masked(284, 6, Channels::Rggb, decimal),
            (b"0209" | b"0212" | b"0214", _) => masked(284, 10, Channels::Grbg, decimal),
            (b"0211", _) => masked(284, 16, Channels::Grbg, decimal),
            (b"0213", _) => masked(284, 10, Channels::Rggb, decimal),
            (b"0215" | b"0216" | b"0217", _) | (b"0220", 816) | (b"0601", 608) => {
                masked(284, 4, Channels::Grbg, decimal)
            }
            (b"0218", 584) => masked(4, 120, Channels::Grbg, decimal),
            (b"0219" | b"0221" | b"0222" | b"0223" | b"0224", _) => {
                masked(4, 0x7c, Channels::Rggb, decimal)
            }
            (b"0225", 2456) | (b"0226", 2468) => Self::Presets(SampleWindow::masked(4, 6, decimal)),
            (b"0227", 2480) => Self::Fixed {
                window: SampleWindow::masked(4, 200, decimal),
                encoding: Encoding::LongQuartet(Channels::Rggb),
            },
            (b"0228" | b"0800" | b"0802", 3316) => {
                Self::Presets(SampleWindow::masked(4, 4, decimal))
            }
            (b"0400", 752) => Self::Fixed {
                window: SampleWindow::masked(4, 732, decimal),
                encoding: Encoding::RedBlue(GainScale::Q8),
            },
            (b"0401", 584) => masked(4, 120, Channels::Grbg, decimal),
            (b"0402", 622) => masked(4, 158, Channels::Grbg, decimal),
            (b"0403", 630) => masked(4, 160, Channels::Grbg, decimal),
            (b"0404", 1228) => masked(4, 162, Channels::Rggb, decimal),
            (b"0405", 648) => Self::RatiosOrSplitQ8(SampleWindow::masked(4, 192, decimal)),
            (b"0500" | b"0502", 256) => plain(4, Channels::Grbg),
            (b"0803", 166) => Self::Fixed {
                window: SampleWindow::masked(4, 36, decimal),
                encoding: Encoding::RedBlue(GainScale::Q11),
            },
            _ => return None,
        })
    }
}

impl SampleWindow {
    fn masked(start: usize, skip: usize, serial: SerialFormat) -> Self {
        Self {
            offset: start + skip,
            mask: Some(Mask { skip, serial }),
        }
    }

    fn read<const N: usize, E>(
        self,
        note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
        row: Row,
        records: &Selection,
    ) -> Result<Option<[u8; N]>, E> {
        let cipher = if let Some(mask) = self.mask {
            let Some(cipher) = Cipher::read(note, records, mask.serial)? else {
                return Ok(None);
            };
            Some((cipher, mask.skip))
        } else {
            None
        };
        let Some(mut data) = note
            .read_field_range(&row, self.offset, N)?
            .and_then(|bytes| bytes.first_chunk().copied())
        else {
            return Ok(None);
        };
        if let Some((cipher, skip)) = cipher {
            cipher.unmask(skip, &mut data);
        }
        Ok(Some(data))
    }
}

fn read_ratios<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    records: &Selection,
) -> Result<Option<[Rational; 2]>, E> {
    let Some(row) = records
        .unique_complete(WHITE_BALANCE_RED_BLUE)
        .filter(|row| row.kind() == Kind::Rational && row.count() == 4)
    else {
        return Ok(None);
    };
    // Only the first two rational values carry known meanings.
    Ok(note
        .read_field(&row)?
        .and_then(|entry| Some([entry.rational(0)?, entry.rational(1)?])))
}

fn short_quartet(bytes: &[u8; QUARTET_BYTES], order: ByteOrder) -> [u64; 4] {
    let [a, b, c, d, e, f, g, h] = *bytes;
    [[a, b], [c, d], [e, f], [g, h]].map(|word| u64::from(order.short(word)))
}

fn long_quartet(bytes: &[u8; LONG_QUARTET_BYTES], order: ByteOrder) -> [u64; 4] {
    let mut words = [0; 4];
    for (word, bytes) in words.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *word = order.long(*bytes).into();
    }
    words
}

struct PresetReference {
    denominator: u64,
    red_q11: u64,
    blue_q11: u64,
}

impl PresetReference {
    fn from_ratios([red, blue]: [Rational; 2]) -> Option<Self> {
        let denominator = u64::try_from(red.denominator.get()).ok()?;
        if !matches!(denominator, 512 | 2048) || red.denominator != blue.denominator {
            return None;
        }
        let red = u64::from(u32::try_from(red.numerator).ok()?);
        let blue = u64::from(u32::try_from(blue.numerator).ok()?);
        let scale = GainScale::Q11.unity();
        (red > 0 && blue > 0).then_some(Self {
            denominator,
            red_q11: red * scale,
            blue_q11: blue * scale,
        })
    }

    fn select(self, bytes: &[u8; PRESET_BYTES], order: ByteOrder) -> Option<AsShotGains> {
        let scale = GainScale::Q11.unity();
        let mut best = None::<(u64, [u64; 4])>;
        let mut ambiguous = false;
        // The three auto settings can carry different gains. Require agreement
        // with the shot's red/blue record within one unit of its stored ratios.
        for bytes in bytes.as_chunks::<QUARTET_BYTES>().0 {
            let [red, green, blue, second_green] = short_quartet(bytes, order);
            if red == 0 || blue == 0 || green != scale || second_green != scale {
                continue;
            }
            let red_error = (red * self.denominator).abs_diff(self.red_q11);
            let blue_error = (blue * self.denominator).abs_diff(self.blue_q11);
            if red_error > scale || blue_error > scale {
                continue;
            }
            let score = red_error + blue_error;
            let sample = [red, green, second_green, blue];
            match best {
                Some((distance, values)) if distance == score => ambiguous |= values != sample,
                Some((distance, _)) if distance < score => {}
                _ => {
                    best = Some((score, sample));
                    ambiguous = false;
                }
            }
        }
        best.filter(|_| !ambiguous)
            .and_then(|(_, sample)| AsShotGains::new(sample))
    }
}

fn coolpix_balance<E>(
    note: &mut Tiff<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    row: Row,
) -> Result<Option<AsShotGains>, E> {
    if row.kind() == Kind::Undefined && row.len() == 2560 {
        // The fixed Coolpix block is big-endian and stores red and blue in Q8.
        return Ok(note
            .read_field_range(&row, 0x4e0, 4)?
            .and_then(|bytes| GainScale::Q8.red_blue(*bytes.first_chunk()?, ByteOrder::Big)));
    }

    let offset = match note
        .read_field_range(&row, 0, NRW_SIGNATURE.len() + 4)?
        .and_then(|bytes| bytes.strip_prefix(NRW_SIGNATURE))
    {
        Some(b"0100") => 0x13e8,
        Some([b'0', b'1', a, b]) if a.is_ascii_digit() && b.is_ascii_digit() => 0x38,
        _ => return Ok(None),
    };
    let order = note.byte_order();
    Ok(note
        .read_field_range(&row, offset, LONG_QUARTET_BYTES)?
        .and_then(|bytes| {
            let [red, green, second_green, blue] = long_quartet(bytes.first_chunk()?, order);
            // NRW stores red and blue at half scale.
            AsShotGains::new([2 * red, green, second_green, 2 * blue])
        }))
}

#[cfg(test)]
mod tests;

//! Foveon CAMF rolling XOR and predictive metadata encodings.

use fax::{BitReader, slice_reader};

const COMPRESSED_HEADER_BYTES: usize = 32;
const CODE_BYTES: usize = 28;

pub(super) enum Encoding {
    Xor { key: u32 },
    Packed { bias: u16, columns: u32, rows: u32 },
    Bytes { bias: u8 },
}

impl Encoding {
    pub(super) fn decode(self, encoded: &[u8], size: usize) -> Option<Vec<u8>> {
        let mut decoded = Vec::new();
        match self {
            Self::Xor { mut key } => {
                decoded.try_reserve_exact(size).ok()?;
                for &byte in encoded {
                    key = key.wrapping_mul(1597).wrapping_add(51749) % 244944;
                    let reduced = ((u64::from(key) * 301593171) >> 24) as u32;
                    let mask = ((((key << 8) - reduced) >> 1) + reduced) >> 17;
                    decoded.push(byte ^ mask as u8);
                }
                Some(decoded)
            }
            Self::Packed {
                bias,
                columns,
                rows,
            } => {
                let samples = (size * 2).div_ceil(3);
                if u64::from(columns) * u64::from(rows) < samples as u64 {
                    return None;
                }
                let mut differences = differences(encoded, samples)?;
                decoded.try_reserve_exact(size).ok()?;
                let mut first = [[bias; 2]; 2];
                let mut previous = [0; 2];
                let mut pending = None;
                let mut columns = (0..columns).cycle();
                let mut row = 1;
                for _ in 0..samples {
                    let column = columns.next()?;
                    if column == 0 {
                        row ^= 1;
                    }
                    let lane = (column & 1) as usize;
                    let predictor = if column < 2 {
                        &mut first[row][lane]
                    } else {
                        &mut previous[lane]
                    };
                    let value = predictor.wrapping_add_signed(differences.next()? as i16);
                    *predictor = value;
                    previous[lane] = value;
                    if let Some(nibble) = pending.take() {
                        decoded.push(nibble | ((value >> 8) as u8 & 0x0f));
                        if decoded.len() < size {
                            decoded.push(value as u8);
                        }
                    } else {
                        decoded.push((value >> 4) as u8);
                        pending = Some((value << 4) as u8);
                    }
                }
                Some(decoded)
            }
            Self::Bytes { mut bias } => {
                let mut differences = differences(encoded, size)?;
                decoded.try_reserve_exact(size).ok()?;
                for _ in 0..size {
                    bias = bias.wrapping_add(differences.next()? as u8);
                    decoded.push(bias);
                }
                Some(decoded)
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Code {
    length: u8,
    magnitude: u8,
}

fn differences(encoded: &[u8], samples: usize) -> Option<impl Iterator<Item = i32> + '_> {
    let header = encoded.first_chunk::<COMPRESSED_HEADER_BYTES>()?;
    let length = u32::from_le_bytes(*header.last_chunk::<4>()?) as usize;
    let data = encoded.get(COMPRESSED_HEADER_BYTES..)?.get(..length)?;
    if samples > data.len().checked_mul(8)? {
        return None;
    }
    let codes = code_table(header.first_chunk()?)?;
    let mut reader = slice_reader(data);
    Some((0..samples).map_while(move |_| {
        let code = if let Some(prefix) = reader.peek(8) {
            codes[usize::from(prefix)]?
        } else {
            let available = reader.bits_to_byte_boundary();
            let prefix = reader.peek(available)? << (8 - available);
            codes[usize::from(prefix)].filter(|code| code.length <= available)?
        };
        reader.consume(code.length).ok()?;
        if code.magnitude == 0 {
            return Some(0);
        }
        let value = i32::from(reader.peek(code.magnitude)?);
        reader.consume(code.magnitude).ok()?;
        Some(if value >= 1 << (code.magnitude - 1) {
            value
        } else {
            value + 1 - (1 << code.magnitude)
        })
    }))
}

fn code_table(header: &[u8; CODE_BYTES]) -> Option<[Option<Code>; 256]> {
    let mut codes = [None; 256];
    for (magnitude, &[length, code]) in header.as_chunks::<2>().0.iter().enumerate() {
        if length == 0 {
            return (magnitude != 0).then_some(codes);
        }
        let free = 8_u8.checked_sub(length)?;
        let width = 1_usize << free;
        let start = usize::from(code) & !(width - 1);
        let entries = &mut codes[start..start + width];
        if entries.iter().any(Option::is_some) {
            return None;
        }
        entries.fill(Some(Code {
            length,
            magnitude: magnitude as u8,
        }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rolling_xor() {
        assert_eq!(
            (Encoding::Xor { key: 1234 })
                .decode(b"\x02\x0a\xd5\xb9\x9e\xa6\x9f\xe1", 8)
                .as_deref(),
            Some(b"CMbM\0\0\x02\0".as_slice())
        );
    }

    #[test]
    fn decodes_signed_differences_and_packs_the_two_sample_lanes() {
        let packed = Encoding::Packed {
            bias: 0x123,
            columns: 4,
            rows: 2,
        };
        assert_eq!(
            packed.decode(&stream(&[0xdc, 0x98]), 12).as_deref(),
            Some(b"\x12\x41\x23\x12\x51\x22\x12\x31\x22\x12\x31\x23".as_slice())
        );
        assert_eq!(
            (Encoding::Bytes { bias: 255 })
                .decode(&stream(&[0xd4]), 4)
                .as_deref(),
            Some(&[0, 0, 255, 254][..])
        );
    }

    #[test]
    fn short_final_codes_must_fit_but_need_no_lookahead_padding() {
        let decode = |encoded: &[u8]| Encoding::Bytes { bias: 1 }.decode(encoded, 8);
        assert_eq!(decode(&stream(&[0])), Some(vec![1; 8]));
        assert_eq!(decode(&stream(&[1])), None);
        assert_eq!(
            decode(&stream(&[1, 0x80])),
            Some(vec![1, 1, 1, 1, 1, 1, 1, 2])
        );
        let mut short_code = stream(&[1]);
        short_code[2] = 3;
        assert_eq!(decode(&short_code), None);
    }

    #[test]
    fn reads_twelve_bit_magnitudes_across_byte_boundaries() {
        let mut encoded = stream(&[0xcf, 0xff, 0xc0, 0]);
        for symbol in 0..=12 {
            encoded[2 * symbol] = 4;
            encoded[2 * symbol + 1] = (symbol as u8) << 4;
        }
        assert_eq!(
            Encoding::Bytes { bias: 0 }.decode(&encoded, 2),
            Some(vec![255, 0])
        );
    }

    #[test]
    fn requires_a_nonempty_terminated_table_of_at_most_eight_bit_codes() {
        let mut encoded = stream(&[0]);
        let decode = |encoded: &[u8]| Encoding::Bytes { bias: 0 }.decode(encoded, 1);
        encoded[0] = 0;
        assert_eq!(decode(&encoded), None);
        encoded[0] = 9;
        assert_eq!(decode(&encoded), None);
        let (entries, _) = encoded[..CODE_BYTES].as_chunks_mut::<2>();
        for (index, entry) in entries.iter_mut().enumerate() {
            *entry = [8, index as u8];
        }
        assert_eq!(decode(&encoded), None);
        encoded[CODE_BYTES - 2] = 0;
        assert_eq!(decode(&encoded), Some(vec![0]));
    }

    #[test]
    fn refuses_overlapping_codes_and_truncated_payloads() {
        let mut corrupt = stream(&[0xff]);
        corrupt[3] = 0; // Both symbols claim the same prefix.
        assert!((Encoding::Bytes { bias: 0 }).decode(&corrupt, 1).is_none());
        assert!(
            (Encoding::Bytes { bias: 0 })
                .decode(&stream(&[0xff]), 5)
                .is_none()
        );
        let mut truncated = stream(&[0xff]);
        assert_eq!(truncated.pop(), Some(0xff));
        assert!(
            (Encoding::Bytes { bias: 0 })
                .decode(&truncated, 1)
                .is_none()
        );
    }

    fn stream(payload: &[u8]) -> Vec<u8> {
        let mut encoded = vec![0; COMPRESSED_HEADER_BYTES];
        encoded[..4].copy_from_slice(&[1, 0, 1, 0x80]);
        encoded[28..].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        encoded.extend_from_slice(payload);
        encoded
    }
}

//! Shared parsing and same-zone expansion of GNS target names in record data.

use crate::{Error, RecordType, ZoneKey};
use gnunet_dns::{MAX_WIRE_NAME_LENGTH, Name};
use gnunet_gnsrecord::ZONE_TEXT_LEN;

const SOA_TAIL_BYTES: usize = 20;
pub(crate) const DNS_REWRITE_BYTES: usize = 2 * MAX_WIRE_NAME_LENGTH + SOA_TAIL_BYTES;
const RELATIVE_LABEL: [u8; 2] = [1, b'+'];
const ZONE_LABEL_BYTES: usize = 1 + ZONE_TEXT_LEN;
const DNS_EXPANSION: usize = ZONE_LABEL_BYTES - RELATIVE_LABEL.len();

pub(crate) fn cstring(data: &[u8]) -> Result<&str, Error> {
    let data = data.strip_suffix(&[0]).ok_or(Error::Malformed)?;
    if data.contains(&0) {
        return Err(Error::Malformed);
    }
    core::str::from_utf8(data).map_err(|_| Error::Malformed)
}

fn dns_shape(kind: RecordType) -> Option<(usize, usize, usize)> {
    match kind {
        RecordType::NS | RecordType::CNAME | RecordType::PTR | RecordType::DNAME => Some((0, 1, 0)),
        RecordType::SOA => Some((0, 2, SOA_TAIL_BYTES)),
        RecordType::MX => Some((2, 1, 0)),
        RecordType::SRV => Some((6, 1, 0)),
        _ => None,
    }
}

fn visit_names(
    data: &[u8],
    offset: usize,
    names: usize,
    tail: usize,
    mut visit: impl FnMut(usize, Name<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let mut remaining = data.get(offset..).ok_or(Error::Truncated)?;
    for _ in 0..names {
        let start = data.len() - remaining.len();
        let (name, next) = Name::uncompressed_prefix(remaining)?;
        visit(start, name)?;
        remaining = next;
    }
    if remaining.len() != tail {
        return Err(Error::Malformed);
    }
    Ok(())
}

pub(crate) fn validate_names(kind: RecordType, data: &[u8]) -> Result<(), Error> {
    if let Some((offset, names, tail)) = dns_shape(kind) {
        visit_names(data, offset, names, tail, |_, _| Ok(()))?;
    }
    Ok(())
}

fn relative_redirect_prefix(target: &str) -> Option<&str> {
    if target == "+" {
        return Some("");
    }
    let prefix = target.strip_suffix(".+")?;
    Some(if prefix.is_empty() {
        ""
    } else {
        &target[..prefix.len() + 1]
    })
}

enum Data<'a> {
    Redirect(&'a str),
    Dns {
        bytes: &'a [u8],
        relative_labels: [Option<usize>; 2],
    },
}

pub(crate) struct Rewrite<'a> {
    data: Data<'a>,
    encoded_len: usize,
}

impl<'a> Rewrite<'a> {
    /// Validate the full payload, returning a plan only when its bytes change.
    pub(crate) fn plan(
        kind: RecordType,
        bytes: &'a [u8],
        name_limit: usize,
    ) -> Result<Option<Self>, Error> {
        if kind == RecordType::REDIRECT {
            let target = cstring(bytes)?;
            let Some(prefix) = relative_redirect_prefix(target) else {
                return Ok(None);
            };
            let name_bytes = prefix
                .len()
                .checked_add(ZONE_TEXT_LEN)
                .ok_or(Error::Overflow)?;
            if target != "+" && name_bytes > name_limit {
                return Err(Error::TooLarge);
            }
            return Ok(Some(Self {
                data: Data::Redirect(prefix),
                encoded_len: name_bytes.checked_add(1).ok_or(Error::Overflow)?,
            }));
        }

        let Some((offset, names, tail)) = dns_shape(kind) else {
            return Ok(None);
        };
        let mut relative_labels = [None; 2];
        let mut slots = relative_labels.iter_mut();
        let mut encoded_len = bytes.len();
        visit_names(bytes, offset, names, tail, |start, name| {
            let name_without_root = &name.wire()[..name.wire_len() - 1];
            // A matching byte suffix can be part of an opaque DNS label.
            if let Some(prefix) = name_without_root.strip_suffix(&RELATIVE_LABEL)
                && name.labels().last() == Some(b"+")
            {
                if name.wire_len() + DNS_EXPANSION > MAX_WIRE_NAME_LENGTH {
                    return Err(Error::TooLarge);
                }
                *slots.next().ok_or(Error::Overflow)? = Some(start + prefix.len());
                encoded_len = encoded_len
                    .checked_add(DNS_EXPANSION)
                    .ok_or(Error::Overflow)?;
            }
            Ok(())
        })?;
        Ok((encoded_len != bytes.len()).then_some(Self {
            data: Data::Dns {
                bytes,
                relative_labels,
            },
            encoded_len,
        }))
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    pub(crate) fn write(self, zone: ZoneKey, output: &mut [u8]) -> Result<&[u8], Error> {
        let result = output.get_mut(..self.encoded_len).ok_or(Error::Capacity)?;
        match self.data {
            Data::Redirect(prefix) => {
                let name_bytes = self.encoded_len - 1;
                result[..prefix.len()].copy_from_slice(prefix.as_bytes());
                zone.write_ztld(&mut result[prefix.len()..name_bytes])?;
                result[name_bytes] = 0;
            }
            Data::Dns {
                bytes,
                relative_labels,
            } => {
                let mut label = [0; ZONE_LABEL_BYTES];
                label[0] = u8::try_from(ZONE_TEXT_LEN).map_err(|_| Error::Overflow)?;
                zone.write_ztld(&mut label[1..])?;
                let (mut source, mut destination) = (0, 0);
                for offset in relative_labels.into_iter().flatten() {
                    let unchanged = &bytes[source..offset];
                    let label_start = destination + unchanged.len();
                    result[destination..label_start].copy_from_slice(unchanged);
                    destination = label_start + label.len();
                    result[label_start..destination].copy_from_slice(&label);
                    source = offset + RELATIVE_LABEL.len();
                }
                result[destination..].copy_from_slice(&bytes[source..]);
            }
        }
        Ok(result)
    }
}

pub(crate) fn rewrite_into<'a>(
    kind: RecordType,
    data: &'a [u8],
    zone: ZoneKey,
    name_limit: usize,
    output: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    match Rewrite::plan(kind, data, name_limit)? {
        Some(rewrite) => rewrite.write(zone, output),
        None => Ok(data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_gnsrecord::ZoneKeyType;

    const ZONE: ZoneKey = ZoneKey::new(ZoneKeyType::Edkey, [7; 32]);

    #[test]
    fn absolute_mx_is_borrowed_after_validating_the_full_data() -> Result<(), Error> {
        let original = b"\0\x0a\x04mail\x07example\0";
        let result = rewrite_into(RecordType::MX, original, ZONE, 255, &mut [])?;
        assert!(core::ptr::eq(result, original));
        assert_eq!(
            rewrite_into(RecordType::MX, b"\0\x0a\x04mail\0extra", ZONE, 255, &mut []),
            Err(Error::Malformed)
        );
        Ok(())
    }

    #[test]
    fn plus_inside_an_opaque_label_is_not_a_same_zone_suffix() -> Result<(), Error> {
        let original = b"\x03x\x01+\0";
        let result = rewrite_into(RecordType::NS, original, ZONE, 255, &mut [])?;
        assert!(core::ptr::eq(result, original));
        Ok(())
    }

    #[test]
    fn same_zone_expansion_preserves_soa_fields_and_checks_capacity() -> Result<(), Error> {
        let prefix = b"\x03ns1\x01+\0\x01+\0";
        let mut soa = [0x7f; 10 + SOA_TAIL_BYTES];
        soa[..prefix.len()].copy_from_slice(prefix);
        let width = soa.len() + 2 * DNS_EXPANSION;
        let mut output = [0x55; DNS_REWRITE_BYTES];
        assert_eq!(
            rewrite_into(RecordType::SOA, &soa, ZONE, 255, &mut output[..width - 1]),
            Err(Error::Capacity)
        );
        assert!(output.iter().all(|byte| *byte == 0x55));
        let result = rewrite_into(RecordType::SOA, &soa, ZONE, 255, &mut output[..width])?;
        let mut zone_text = [0; ZONE_TEXT_LEN];
        ZONE.write_ztld(&mut zone_text)?;
        let label_bytes = &[ZONE_TEXT_LEN as u8];
        let expected: [&[u8]; 8] = [
            b"\x03ns1",
            label_bytes,
            &zone_text,
            b"\0",
            label_bytes,
            &zone_text,
            b"\0",
            &soa[prefix.len()..],
        ];
        assert!(
            result
                .iter()
                .copied()
                .eq(expected.into_iter().flatten().copied())
        );

        let mut long_name = [b'x'; MAX_WIRE_NAME_LENGTH + 1 - DNS_EXPANSION];
        for offset in [0, 64, 128] {
            long_name[offset] = 63;
        }
        long_name[192] = 3;
        long_name[196..].copy_from_slice(b"\x01+\0");
        assert_eq!(
            rewrite_into(RecordType::NS, &long_name, ZONE, 255, &mut output),
            Err(Error::TooLarge)
        );
        Ok(())
    }
}

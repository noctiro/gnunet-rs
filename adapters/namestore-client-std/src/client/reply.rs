//! Reply context derived from the original NAMESTORE request.
use crate::{Kind, SecretKey, ipc, types::MAX_LABEL_BYTES};
use gnunet_idna::{Limits, NativeProfile, Workspace, normalize_nfc};
use gnunet_types::Error as Fault;
use gnunet_wire::official::identity::SecretKeyView;
use zeroize::Zeroizing;

pub(super) enum Expected {
    Store,
    Lookup(Lookup),
    ZoneToName(SecretKey),
    EditBegin,
    EditCancel,
    Iterator(Option<SecretKey>),
    Monitor(Option<SecretKey>),
}

impl Expected {
    pub(super) fn from_request(
        request: ipc::Request<'_>,
        label_bytes: usize,
    ) -> Result<Self, Fault> {
        Ok(match request {
            ipc::Request::Store { .. } => Self::Store,
            ipc::Request::Lookup { zone, label, .. } => Self::Lookup(Lookup {
                zone: copy_key(zone)?,
                label: canonical_label(label.wire_bytes(), label_bytes)?,
            }),
            ipc::Request::ZoneToName { zone, .. } => Self::ZoneToName(copy_key(zone)?),
            ipc::Request::EditBegin { .. } => Self::EditBegin,
            ipc::Request::EditCancel { .. } => Self::EditCancel,
            ipc::Request::IterateStart { zone, .. } => {
                Self::Iterator(zone.map(copy_key).transpose()?)
            }
            ipc::Request::MonitorStart { zone, .. } => {
                Self::Monitor(zone.map(copy_key).transpose()?)
            }
            ipc::Request::IterateNext { .. }
            | ipc::Request::IterateStop { .. }
            | ipc::Request::MonitorNext { .. } => return Err(Fault::Conflict),
        })
    }

    pub(super) const fn kind(&self) -> Kind {
        match self {
            Self::Store => Kind::Store,
            Self::Lookup(_) => Kind::Lookup,
            Self::ZoneToName(_) => Kind::ZoneToName,
            Self::EditBegin => Kind::EditBegin,
            Self::EditCancel => Kind::EditCancel,
            Self::Iterator(_) => Kind::Iterator,
            Self::Monitor(_) => Kind::Monitor,
        }
    }
}

pub(super) struct Lookup {
    zone: SecretKey,
    label: Zeroizing<Vec<u8>>,
}

impl Lookup {
    pub(super) fn check(
        &self,
        response: ipc::Response<'_>,
        max_records: usize,
    ) -> Result<(), Fault> {
        let ipc::Response::Lookup {
            zone,
            label,
            records,
            found,
            reserved,
            ..
        } = response
        else {
            return Err(Fault::Malformed);
        };
        let count = records.count();
        if reserved != 0
            || !matches!(found, -1..=1)
            || (found != 1 && count != 0)
            || (count == 0 && !records.bytes().is_empty())
            || label.wire_bytes() != self.label.as_slice()
        {
            return Err(Fault::Malformed);
        }
        if usize::from(count) > max_records {
            return Err(Fault::TooLarge);
        }
        check_zone(Some(&self.zone), zone)
    }
}

fn copy_key(key: SecretKeyView<'_>) -> Result<SecretKey, Fault> {
    SecretKey::from_serialized(key.expose_serialized())
}

pub(super) fn check_zone(
    expected: Option<&SecretKey>,
    actual: SecretKeyView<'_>,
) -> Result<(), Fault> {
    if let Some(expected) = expected
        && !expected.constant_time_eq(&copy_key(actual)?)
    {
        return Err(Fault::Authentication);
    }
    Ok(())
}

fn canonical_label(bytes: &[u8], maximum: usize) -> Result<Zeroizing<Vec<u8>>, Fault> {
    if bytes.is_ascii() {
        return retain_label(bytes);
    }
    let mut normalized = Zeroizing::new([0; MAX_LABEL_BYTES]);
    let size = normalize_nfc(
        bytes,
        &mut normalized[..maximum],
        &mut Workspace::new(),
        Limits {
            maximum_input_bytes: maximum,
        },
        NativeProfile::Libunistring1_5Unicode18_0,
    )
    .map_err(|err| match err {
        gnunet_idna::Error::Capacity | gnunet_idna::Error::Resource => Fault::TooLarge,
        gnunet_idna::Error::InteriorNul | gnunet_idna::Error::Native(_) => Fault::InvalidInput,
    })?;
    retain_label(&normalized[..size])
}

fn retain_label(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Fault> {
    let mut label = Zeroizing::new(Vec::new());
    label
        .try_reserve_exact(bytes.len())
        .map_err(|_| Fault::Capacity)?;
    label.extend_from_slice(bytes);
    Ok(label)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_gnsrecord::RECORD_HEADER_LEN;
    use gnunet_types::AbsoluteTime;

    fn lookup(zone: SecretKeyView<'_>, bytes: &[u8]) -> Result<Lookup, Fault> {
        let request = ipc::Request::Lookup {
            rid: 1,
            zone,
            label: ipc::CString::new(bytes)?,
            filter: 0,
            unused: 0,
        };
        let Expected::Lookup(expected) = Expected::from_request(request, MAX_LABEL_BYTES)? else {
            return Err(Fault::Conflict);
        };
        Ok(expected)
    }

    #[test]
    fn lookup_accepts_only_the_original_normalized_identity_and_reply_kind() -> Result<(), Fault> {
        let zone = SecretKey::anonymous();
        let zone = zone.view()?;
        let original = "E\u{301}tage".as_bytes();
        let expected = lookup(zone, original)?;
        let label = ipc::CString::new("Étage".as_bytes())?;
        let records = ipc::Records::empty()?;
        for (echo, result) in [
            (label, Ok(())),
            (ipc::CString::new(original)?, Err(Fault::Malformed)),
            (
                ipc::CString::new("étage".as_bytes())?,
                Err(Fault::Malformed),
            ),
        ] {
            let reply = ipc::Response::Lookup {
                rid: 1,
                zone,
                label: echo,
                found: 1,
                reserved: 0,
                records,
            };
            assert_eq!(expected.check(reply, 1), result);
        }
        assert_eq!(
            expected.check(
                ipc::Response::Records {
                    rid: 1,
                    zone,
                    label,
                    expires: AbsoluteTime::from_micros(1),
                    records,
                },
                1
            ),
            Err(Fault::Malformed)
        );
        Ok(())
    }

    #[test]
    fn lookup_distinguishes_filtered_hits_misses_and_errors() -> Result<(), Fault> {
        let zone = SecretKey::anonymous();
        let zone = zone.view()?;
        let longest = [b'a'; MAX_LABEL_BYTES];
        let label = ipc::CString::new(&longest)?;
        let expected = lookup(zone, &longest)?;
        let empty = ipc::Records::empty()?;
        let padded_empty = ipc::Records::new(&[0], 0)?;
        let record = ipc::Records::new(&[0; RECORD_HEADER_LEN], 1)?;
        for (found, reserved, records, result) in [
            (1, 0, record, Ok(())),
            (1, 0, empty, Ok(())),
            (0, 0, empty, Ok(())),
            (-1, 0, empty, Ok(())),
            (2, 0, empty, Err(Fault::Malformed)),
            (1, 1, empty, Err(Fault::Malformed)),
            (0, 0, record, Err(Fault::Malformed)),
            (-1, 0, record, Err(Fault::Malformed)),
            (0, 0, padded_empty, Err(Fault::Malformed)),
        ] {
            let reply = ipc::Response::Lookup {
                rid: 1,
                zone,
                label,
                found,
                reserved,
                records,
            };
            assert_eq!(
                expected.check(reply, 1),
                result,
                "found={found} reserved={reserved}"
            );
        }
        Ok(())
    }
}

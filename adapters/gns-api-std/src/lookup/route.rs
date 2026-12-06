//! Shared starting-zone selection for full-name GNS clients.

use gnunet_config::Configuration;
use gnunet_gns_client_host::{LocalOptions, ZoneKey};
use gnunet_identity_client_host::Identity;
use gnunet_types::Error as Fault;
use tokio::time::Instant;

/// Failure before an explicit-zone lookup can be submitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    /// The selected mapping is present but cannot supply a public zone key.
    Configuration(Fault),
    /// The input or local storage cannot support this lookup.
    Protocol(Fault),
    /// The caller's original native deadline elapsed during selection.
    Deadline,
}

/// An explicit starting zone, borrowing the remaining name from the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route<'name> {
    zone: ZoneKey,
    name: &'name [u8],
    options: LocalOptions,
}

impl<'name> Route<'name> {
    /// Select a direct zTLD first, then the longest configured suffix. A
    /// matching but invalid mapping fails selection. Absence calls for IDENTITY.
    pub fn select(
        configuration: &Configuration,
        name: &'name [u8],
        options: LocalOptions,
        hard: Option<Instant>,
    ) -> Result<Option<Self>, Failure> {
        let check = || {
            if hard.is_some_and(|hard| Instant::now() >= hard) {
                return Err(Failure::Deadline);
            }
            Ok(())
        };
        check()?;
        if name.is_empty() {
            return Err(Failure::Protocol(Fault::InvalidInput));
        }
        let (prefix, suffix) = name
            .iter()
            .rposition(|&b| b == b'.')
            .map_or((b"@".as_slice(), name), |at| (&name[..at], &name[at + 1..]));
        if let Ok(text) = std::str::from_utf8(suffix)
            && let Ok(zone) = ZoneKey::from_ztld(text)
        {
            return Ok(Some(Self {
                zone,
                name: prefix,
                options,
            }));
        }

        let configured = |key: &[u8], relative| {
            configuration
                .get(b"gns", key)
                .map(|value| {
                    let text = std::str::from_utf8(value)
                        .map_err(|_| Failure::Configuration(Fault::Malformed))?;
                    let zone = ZoneKey::from_ztld(text).map_err(Failure::Configuration)?;
                    Ok(Self {
                        zone,
                        name: relative,
                        options,
                    })
                })
                .transpose()
        };
        if !name.starts_with(b".") {
            check()?;
            let mut key = Vec::new();
            let len = name
                .len()
                .checked_add(1)
                .ok_or(Failure::Protocol(Fault::Overflow))?;
            key.try_reserve_exact(len)
                .map_err(|_| Failure::Protocol(Fault::Capacity))?;
            key.push(b'.');
            key.extend_from_slice(name);
            if let Some(route) = configured(&key, b"@")? {
                return Ok(Some(route));
            }
        }
        // Each candidate with an existing separator already has its leading
        // dot. The C scan starts at that separator even for a leading dot.
        for (at, _) in name.iter().enumerate().filter(|(_, b)| **b == b'.') {
            check()?;
            if let Some(route) = configured(&name[at..], &name[..at])? {
                return Ok(Some(route));
            }
        }
        Ok(None)
    }

    /// Bind an original IDENTITY suffix result and select the official local
    /// policy. The suffix must match the whole name or start after a dot.
    pub fn from_ego(name: &'name [u8], identity: &Identity) -> Result<Self, Fault> {
        let name = relative_to_ego(name, identity.name()).ok_or(Fault::Malformed)?;
        let options = if name.contains(&b'.') {
            LocalOptions::LOCAL_MASTER
        } else {
            LocalOptions::NO_DHT
        };
        let zone = ZoneKey::from_wire(&identity.public_key()?)?;
        Ok(Self {
            zone,
            name,
            options,
        })
    }

    /// Use the selected zone, borrowed relative name and wire lookup options.
    #[must_use]
    pub const fn into_parts(self) -> (ZoneKey, &'name [u8], LocalOptions) {
        (self.zone, self.name, self.options)
    }
}

fn relative_to_ego<'a>(name: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    if name == suffix {
        Some(b"@")
    } else {
        name.strip_suffix(suffix)?.strip_suffix(b".")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_gns_client_host::ZoneKeyType;

    #[test]
    fn ego_suffix_including_an_empty_ego_must_match_at_a_label_boundary() {
        assert_eq!(relative_to_ego(b"host.", b""), Some(b"host".as_slice()));
        assert_eq!(relative_to_ego(b"host", b""), None);
        assert_eq!(relative_to_ego(b"host", b"host"), Some(b"@".as_slice()));
        assert_eq!(relative_to_ego(b"host", b"ost"), None);
    }

    #[test]
    fn configured_suffix_wins_by_length_and_uses_the_original_dots()
    -> Result<(), Box<dyn std::error::Error>> {
        let zone = ZoneKey::new(ZoneKeyType::Edkey, [7; 32]);
        let mut text = [0; 64];
        let text = zone.write_ztld(&mut text)?.as_bytes();
        let mut config = Configuration::default();
        config.set_value(b"gns", b".suffix", Some(text))?;
        config.set_value(b"gns", b"..suffix", Some(b"invalid"))?;
        config.set_value(b"gns", b".", Some(text))?;
        for (name, relative) in [
            (b".suffix".as_slice(), b"".as_slice()),
            (b"host.suffix", b"host"),
            (b"suffix", b"@"),
            (b"host.", b"host"),
        ] {
            assert_eq!(
                Route::select(&config, name, LocalOptions::NO_DHT, None)
                    .map(|route| route.map(Route::into_parts)),
                Ok(Some((zone, relative, LocalOptions::NO_DHT)))
            );
        }
        config.set_value(b"gns", b".host.suffix", Some(b"invalid"))?;
        assert_eq!(
            Route::select(&config, b"host.suffix", LocalOptions::DEFAULT, None),
            Err(Failure::Configuration(Fault::Malformed))
        );
        assert_eq!(
            Route::select(&config, b"missing", LocalOptions::DEFAULT, None),
            Ok(None)
        );
        Ok(())
    }

    #[test]
    fn direct_zone_precedes_configuration_but_not_the_native_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        let zone = ZoneKey::new(ZoneKeyType::Edkey, [9; 32]);
        let mut name = [0; 5 + 64];
        name[..5].copy_from_slice(b"host.");
        let len = zone.write_ztld(&mut name[5..])?.len();
        let name = &name[..5 + len];
        let mut config = Configuration::default();
        config.set_value(b"gns", &name[4..], Some(b"invalid"))?;
        assert_eq!(
            Route::select(&config, name, LocalOptions::DEFAULT, None)
                .map(|route| route.map(Route::into_parts)),
            Ok(Some((zone, b"host".as_slice(), LocalOptions::DEFAULT)))
        );
        assert_eq!(
            Route::select(&config, name, LocalOptions::DEFAULT, Some(Instant::now())),
            Err(Failure::Deadline)
        );
        Ok(())
    }
}

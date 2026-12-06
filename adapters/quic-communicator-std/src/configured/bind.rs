//! Parse official `BINDTO` or comma-separated explicit native listeners.
use super::{Failure, rust_section};
use crate::{
    Bindings, Profile,
    bindings::{BindPlan, DialClass},
    profile::section,
};
use gnunet_config::Configuration;
use gnunet_service_runtime::network::{IpFamilies, IpFamily};
use std::net::{IpAddr, SocketAddr};

const MAX_ADDRESS_BYTES: usize = 64;
// Allow the longest numeric address with a zone, plus list separators and spaces.
const MAX_LIST_BYTES: usize = Bindings::MAX_LISTENERS * (MAX_ADDRESS_BYTES + 2);
const BIND_KEYS: [&[u8]; 2] = [b"BINDTO4", b"BINDTO6"];
const DIAL_KEYS: [(DialClass, &[u8]); 3] = [
    (DialClass::V4, b"DIALFROM4"),
    (DialClass::V6, b"DIALFROM6"),
    (DialClass::V6LinkLocal, b"DIALFROM6_LINK_LOCAL"),
];

pub(super) fn read(
    c: &Configuration,
    profile: Profile,
    override_bindings: Option<Bindings>,
) -> Result<BindPlan, Failure> {
    let official = section(profile);
    let disable_v6 = c
        .get_optional_yesno(official, b"DISABLE_V6")?
        .unwrap_or(false);
    // The host replaces the entire bind plan, including its dial sources.
    // Restrictions such as DISABLE_V6 still come from this profile.
    if let Some(bindings) = override_bindings {
        return required(bindings, disable_v6);
    }
    let native = rust_section(profile);
    let [ipv4, ipv6] = BIND_KEYS.map(|key| c.get(native, key));
    let dial_sources = DIAL_KEYS.map(|(class, key)| (class, c.get(native, key)));
    let configured = c.get(official, b"BINDTO");
    if ipv4.is_some() || ipv6.is_some() {
        if configured.is_some() {
            return Err("explicit communicator bindings conflict with official BINDTO".into());
        }
        let ipv4 = explicit_addresses(ipv4, IpFamily::V4)?;
        let ipv6 = explicit_addresses(ipv6, IpFamily::V6)?;
        let mut bindings = Bindings::try_from_entries(ipv4.chain(ipv6))?;
        for (class, source) in dial_sources {
            if let Some(source) = source {
                let address = bind_text(source, MAX_ADDRESS_BYTES)?.parse::<SocketAddr>()?;
                if DialClass::for_address(address) != class {
                    return Err(match class {
                        DialClass::V4 => "DIALFROM4 requires an IPv4 listener",
                        DialClass::V6 => "DIALFROM6 requires a portable IPv6 listener",
                        DialClass::V6LinkLocal => {
                            "DIALFROM6_LINK_LOCAL requires a scoped IPv6 link-local listener"
                        }
                    }
                    .into());
                }
                bindings = bindings.with_dial_source(address)?;
            }
        }
        return required(bindings, disable_v6);
    }
    if dial_sources.iter().any(|(_, source)| source.is_some()) {
        return Err("dial source selection requires explicit native listeners".into());
    }
    let bytes = configured.ok_or("missing communicator BINDTO")?;
    let text = bind_text(bytes, MAX_ADDRESS_BYTES)?;
    if bytes.iter().all(u8::is_ascii_digit) {
        let port = text.parse()?;
        return Ok(if disable_v6 {
            Bindings::wildcard(port, IpFamilies::V4).into()
        } else {
            BindPlan::Available {
                port,
                families: IpFamilies::Both,
            }
        });
    }
    let socket = match text.parse::<SocketAddr>() {
        Ok(socket) => socket,
        Err(_) => {
            let plain = text
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .unwrap_or(text);
            SocketAddr::new(plain.parse::<IpAddr>()?, 0)
        }
    };
    // In the official configuration DISABLE_V6 chooses a port-only
    // wildcard family; a literal address already selects its own family.
    Ok(Bindings::try_from(socket)?.into())
}

fn required(bindings: Bindings, disable_v6: bool) -> Result<BindPlan, Failure> {
    if disable_v6 && bindings.addresses().any(|address| address.is_ipv6()) {
        return Err("explicit communicator IPv6 binding conflicts with DISABLE_V6".into());
    }
    Ok(bindings.into())
}

fn explicit_addresses(
    bytes: Option<&[u8]>,
    family: IpFamily,
) -> Result<impl Iterator<Item = Result<SocketAddr, Failure>> + '_, Failure> {
    let text = bytes
        .map(|value| bind_text(value, MAX_LIST_BYTES))
        .transpose()?;
    Ok(text
        .into_iter()
        .flat_map(|text| text.split(','))
        .map(move |item| {
            let item = item.trim_ascii();
            if item.is_empty() || item.len() > MAX_ADDRESS_BYTES {
                return Err("invalid communicator bind address list entry".into());
            }
            let address = item.parse::<SocketAddr>()?;
            if !family.matches_native(address) {
                return Err(match family {
                    IpFamily::V4 => "BINDTO4 requires native IPv4 addresses",
                    IpFamily::V6 => "BINDTO6 requires native IPv6 addresses",
                }
                .into());
            }
            Ok(address)
        }))
}

fn bind_text(bytes: &[u8], max_bytes: usize) -> Result<&str, Failure> {
    if bytes.is_empty() || bytes.len() > max_bytes || bytes.contains(&0) {
        return Err("invalid communicator bind address".into());
    }
    Ok(std::str::from_utf8(bytes)?)
}

pub(super) fn is_configured(c: &Configuration, profile: Profile) -> bool {
    let native = rust_section(profile);
    c.get(section(profile), b"BINDTO").is_some()
        || BIND_KEYS.iter().any(|key| c.get(native, key).is_some())
        || DIAL_KEYS
            .iter()
            .any(|(_, key)| c.get(native, key).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_service_runtime::network::{BindAttemptError, listener_socket::BindAddress};

    #[test]
    fn each_dial_source_names_the_original_listener() -> Result<(), Failure> {
        for profile in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            let section = rust_section(profile);
            config.set_value(section, b"DIALFROM4", Some(b"127.0.0.1:0"))?;
            assert!(crate::configured::Configured::read_if_bound(&config, profile).is_err());
            config.set_value(section, b"BINDTO4", Some(b"0.0.0.0:2086,127.0.0.1:0"))?;
            config.set_value(
                section,
                b"BINDTO6",
                Some(b"[::]:2086,[::1]:0,[fe80::1%7]:0"),
            )?;
            config.set_value(section, b"DIALFROM6", Some(b"[::1]:0"))?;
            config.set_value(section, b"DIALFROM6_LINK_LOCAL", Some(b"[fe80::1%7]:0"))?;
            let sources = read(&config, profile, None)?.dial_sources();
            assert_eq!(sources[DialClass::V4], Some(1));
            assert_eq!(sources[DialClass::V6], Some(3));
            assert_eq!(sources[DialClass::V6LinkLocal], Some(4));

            for invalid in [b"127.0.0.1:0".as_slice(), b"[::1]:2086", b"[fe80::1%7]:0"] {
                config.set_value(section, b"DIALFROM6", Some(invalid))?;
                assert!(
                    read(&config, profile, None).is_err(),
                    "accepted {invalid:?}"
                );
            }
            config.set_value(section, b"DIALFROM6", Some(b"[::1]:0"))?;
            for invalid in [b"[::1]:0".as_slice(), b"[fe80::1]:0", b"[fe80::1%8]:0"] {
                config.set_value(section, b"DIALFROM6_LINK_LOCAL", Some(invalid))?;
                assert!(
                    read(&config, profile, None).is_err(),
                    "accepted {invalid:?}"
                );
            }
            // A host override supplies its own sources alongside its listeners.
            let source = "[::]:0".parse()?;
            let bindings = Bindings::try_from(source)?.with_dial_source(source)?;
            let sources = read(&config, profile, Some(bindings))?.dial_sources();
            assert_eq!(sources[DialClass::V4], None);
            assert_eq!(sources[DialClass::V6], Some(0));
            assert_eq!(sources[DialClass::V6LinkLocal], None);
        }
        Ok(())
    }

    #[test]
    fn explicit_lists_keep_each_address_and_interface_scope() -> Result<(), Failure> {
        for profile in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            config.set_value(
                rust_section(profile),
                b"BINDTO4",
                Some(b"127.0.0.1:2086, 0.0.0.0:0"),
            )?;
            config.set_value(
                rust_section(profile),
                b"BINDTO6",
                Some(b"[fe80::1%7]:2086, [fe80::1%8]:2086, [::]:2087, [::1]:0"),
            )?;
            let BindPlan::Required(bindings) = read(&config, profile, None)? else {
                return Err("explicit listeners may not skip a family".into());
            };
            let expected = [
                "127.0.0.1:2086".parse()?,
                "0.0.0.0:0".parse()?,
                "[fe80::1%7]:2086".parse()?,
                "[fe80::1%8]:2086".parse()?,
                "[::]:2087".parse()?,
                "[::1]:0".parse()?,
            ];
            assert!(bindings.addresses().eq(expected));
            config.set_value(section(profile), b"BINDTO", Some(b"0"))?;
            assert!(read(&config, profile, None).is_err());
            let override_plan = read(
                &config,
                profile,
                Some(Bindings::try_from_addresses(expected)?),
            )?;
            assert!(override_plan.addresses().eq(expected));
            config.set_value(section(profile), b"DISABLE_V6", Some(b"YES"))?;
            assert!(
                read(
                    &config,
                    profile,
                    Some(Bindings::try_from_addresses(expected)?)
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_empty_entries_wrong_families_and_conflicts() -> Result<(), Failure> {
        let profile = Profile::Raw;
        let invalid: &[(&[u8], &[u8])] = &[
            (b"BINDTO4", b"127.0.0.1:0,"),
            (b"BINDTO4", b"[::1]:0"),
            (b"BINDTO4", b"127.0.0.1:2086,0.0.0.0:2086"),
            (b"BINDTO4", b"127.0.0.1:0,127.0.0.1:0"),
            (b"BINDTO6", b"127.0.0.1:0"),
            (b"BINDTO6", b"[::ffff:127.0.0.1]:0"),
            (b"BINDTO6", b"[fe80::1]:2086"),
            (b"BINDTO6", b"[::]:2086,[::1]:2086"),
            (b"BINDTO6", b"[fe80::1%7]:2086,[fe80:0::1%7]:2086"),
        ];
        for &(key, value) in invalid {
            let mut config = Configuration::default();
            config.set_value(rust_section(profile), key, Some(value))?;
            assert!(read(&config, profile, None).is_err(), "accepted {value:?}");
        }
        Ok(())
    }

    #[test]
    fn family_unavailability_is_optional_only_for_a_scalar_port() -> Result<(), Failure> {
        for profile in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            let mut explicit = Configuration::default();
            config.set_value(section(profile), b"BINDTO", Some(b"0"))?;
            explicit.set_value(rust_section(profile), b"BINDTO4", Some(b"0.0.0.0:0"))?;
            explicit.set_value(rust_section(profile), b"BINDTO6", Some(b"[::]:0"))?;
            for missing in [IpFamily::V4, IpFamily::V6] {
                let open = |_, address: BindAddress| {
                    if IpFamily::from(address.address()) == missing {
                        Err(BindAttemptError::FamilyUnavailable(missing))
                    } else {
                        Ok(())
                    }
                };
                assert_eq!(read(&config, profile, None)?.try_bind(open), Ok(()));
                assert_eq!(read(&explicit, profile, None)?.try_bind(open), Err(missing));
            }
        }
        Ok(())
    }

    #[test]
    fn checks_the_listener_limit_across_both_families() -> Result<(), Failure> {
        let profile = Profile::Http3;
        let mut config = Configuration::default();
        let v4 = (1..Bindings::MAX_LISTENERS)
            .map(|n| format!("127.0.0.{n}:0"))
            .collect::<Vec<_>>()
            .join(",");
        config.set_value(rust_section(profile), b"BINDTO4", Some(v4.as_bytes()))?;
        config.set_value(rust_section(profile), b"BINDTO6", Some(b"[::1]:0"))?;
        assert_eq!(read(&config, profile, None)?.len(), Bindings::MAX_LISTENERS);
        config.set_value(
            rust_section(profile),
            b"BINDTO6",
            Some(b"[::1]:0,[fe80::1%7]:0"),
        )?;
        assert!(read(&config, profile, None).is_err());
        Ok(())
    }
}

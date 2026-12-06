//! Official communicator configuration plus explicit finite Rust resource policy.
use crate::{Limits, Nat, Profile, Sources, bindings::BindPlan, profile::section};
use gnunet_client_host::EndpointSource;
use gnunet_config::{Configuration, Environment, ProcessEnvironment};
use gnunet_nat_client_host as nat;
use std::{error::Error, path::PathBuf, time::Duration};
mod bind;
pub(crate) mod credentials;
type Failure = Box<dyn Error>;

/// One configured TLS pair. No file is opened while parsing configuration.
struct Pair {
    key: PathBuf,
    certificate: PathBuf,
}

enum CredentialDefaults {
    ExplicitPair,
    #[cfg(any(feature = "program", test))]
    StandaloneHttp3,
}

impl Pair {
    fn read(
        config: &Configuration,
        section: &[u8],
        environment: &impl Environment,
        defaults: CredentialDefaults,
    ) -> Result<Option<Self>, Failure> {
        let filename = |name: &[u8]| {
            config
                .get(section, name)
                .map(|_| config.get_filename(section, name, environment))
                .transpose()
        };
        let pair = match (filename(b"KEY_FILE")?, filename(b"CERT_FILE")?, defaults) {
            (Some(key), Some(certificate), _) => Self { key, certificate },
            #[cfg(any(feature = "program", test))]
            (key, certificate, CredentialDefaults::StandaloneHttp3) => {
                // The native program owns GNUnet's two independent cwd defaults.
                let cwd = environment.current_dir()?;
                Self {
                    key: key.unwrap_or_else(|| cwd.join("https.key")),
                    certificate: certificate.unwrap_or_else(|| cwd.join("https.crt")),
                }
            }
            (None, None, _) => return Ok(None),
            _ => return Err("KEY_FILE and CERT_FILE must be configured together".into()),
        };
        if pair.key == pair.certificate {
            return Err("KEY_FILE and CERT_FILE must differ".into());
        }
        Ok(Some(pair))
    }
}

/// Prepared communicator configuration, without native sockets or TLS I/O.
pub struct Configured {
    profile: Profile,
    pub(crate) bind: BindPlan,
    pair: Option<Pair>,
    pub(crate) limits: Limits,
    pub(crate) frame_pool_bytes: usize,
    nat_addresses: usize,
}
fn rust_section(profile: Profile) -> &'static [u8] {
    match profile {
        Profile::Raw => b"communicator-quic-rust",
        Profile::Http3 => b"communicator-http3-rust",
    }
}
fn number(c: &Configuration, s: &[u8], k: &[u8], default: usize) -> Result<usize, Failure> {
    Ok(c.get_optional_number(s, k)?
        .map(usize::try_from)
        .transpose()?
        .unwrap_or(default))
}
fn time(c: &Configuration, s: &[u8], k: &[u8], default: Duration) -> Result<Duration, Failure> {
    let value = c
        .get_optional_time(s, k)?
        .unwrap_or(u64::try_from(default.as_micros())?);
    if value == 0 || value == u64::MAX {
        return Err("communicator deadlines must be finite and positive".into());
    }
    Ok(Duration::from_micros(value))
}
impl Configured {
    /// The original raw QUIC or HTTP/3 wire profile.
    #[must_use]
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    pub(crate) fn native_sources(
        &self,
        sources: Sources<EndpointSource>,
    ) -> Result<Sources, nat::Error> {
        let Sources {
            transport,
            pils,
            nat,
        } = sources;
        let nat = match nat.filter(|_| self.bind.has_portable_listener()) {
            Some(source) => Some(Nat {
                source,
                profiles: nat::Profiles::same(nat::native_profile()?),
                addresses: self.nat_addresses,
            }),
            None => None,
        };
        Ok(Sources {
            transport,
            pils,
            nat,
        })
    }

    /// Read embedded communicator settings using the process filename context.
    pub fn read(c: &Configuration, profile: Profile) -> Result<Self, Failure> {
        Self::read_with_environment(c, profile, &ProcessEnvironment)
    }

    /// Enable the embedded communicator when either its official `BINDTO` or
    /// a Rust `BINDTO4`/`BINDTO6` address list is configured.
    pub fn read_if_bound(c: &Configuration, profile: Profile) -> Result<Option<Self>, Failure> {
        if !bind::is_configured(c, profile) {
            return Ok(None);
        }
        Self::read(c, profile).map(Some)
    }

    /// Read embedded settings and resolve configured filenames through the
    /// caller's context. An omitted pair stays in memory. No credential file or
    /// listener is opened here.
    pub fn read_with_environment(
        c: &Configuration,
        profile: Profile,
        environment: &impl Environment,
    ) -> Result<Self, Failure> {
        Self::read_with_defaults(
            c,
            profile,
            environment,
            CredentialDefaults::ExplicitPair,
            None,
        )
    }

    /// Read the configured protocol and credentials, replacing the configured
    /// bind addresses and dial sources with the host's explicit selection.
    ///
    /// # Errors
    /// Rejects an IPv6 binding when IPv6 is disabled, and invalid profile settings.
    pub fn read_with_bindings(
        c: &Configuration,
        profile: Profile,
        bindings: crate::Bindings,
    ) -> Result<Self, Failure> {
        Self::read_with_defaults(
            c,
            profile,
            &ProcessEnvironment,
            CredentialDefaults::ExplicitPair,
            Some(bindings),
        )
    }

    #[cfg(any(feature = "program", test))]
    pub(crate) fn read_standalone(
        c: &Configuration,
        profile: Profile,
        environment: &impl Environment,
    ) -> Result<Self, Failure> {
        let defaults = match profile {
            Profile::Raw => CredentialDefaults::ExplicitPair,
            Profile::Http3 => CredentialDefaults::StandaloneHttp3,
        };
        Self::read_with_defaults(c, profile, environment, defaults, None)
    }

    fn read_with_defaults(
        c: &Configuration,
        profile: Profile,
        environment: &impl Environment,
        defaults: CredentialDefaults,
        override_bindings: Option<crate::Bindings>,
    ) -> Result<Self, Failure> {
        let official = section(profile);
        let rust = rust_section(profile);
        let bind = bind::read(c, profile, override_bindings)?;
        let pair = Pair::read(c, official, environment, defaults)?;
        let mut l = Limits::default();
        l.backend.connections = number(c, rust, b"CONNECTIONS", l.backend.connections)?;
        l.backend.bidi = u32::try_from(number(c, rust, b"BIDI_STREAMS", l.backend.bidi as usize)?)?;
        l.backend.receive_bytes = u32::try_from(number(
            c,
            rust,
            b"CONNECTION_RECEIVE_BYTES",
            l.backend.receive_bytes as usize,
        )?)?;
        l.backend.stream_bytes = u32::try_from(number(
            c,
            rust,
            b"STREAM_RECEIVE_BYTES",
            l.backend.stream_bytes as usize,
        )?)?;
        l.backend.send_bytes = u64::try_from(number(
            c,
            rust,
            b"SEND_BYTES",
            l.backend.send_bytes as usize,
        )?)?;
        l.backend.initial_bytes = u64::try_from(number(
            c,
            rust,
            b"INITIAL_SEND_BYTES",
            l.backend.initial_bytes as usize,
        )?)?;
        l.backend.idle = time(c, rust, b"QUIC_IDLE_TIMEOUT", l.backend.idle)?;
        l.raw_body = number(c, rust, b"RAW_RECEIVE_BYTES", l.raw_body)?;
        l.h3_body = number(c, rust, b"H3_RECEIVE_BYTES", l.h3_body)?;
        l.h3_headers = number(c, rust, b"H3_HEADER_BYTES", l.h3_headers)?;
        l.h3_polls = number(c, rust, b"H3_POLLS", l.h3_polls)?;
        l.h3_requests = u64::try_from(number(
            c,
            rust,
            b"H3_REQUESTS",
            usize::try_from(l.h3_requests)?,
        )?)?;
        l.h3_request_timeout = time(c, rust, b"H3_REQUEST_TIMEOUT", l.h3_request_timeout)?;
        l.output_frames = number(c, rust, b"OUTPUT_FRAMES", l.output_frames)?;
        l.output_bytes = number(c, rust, b"OUTPUT_BYTES", l.output_bytes)?;
        l.io_slice = number(c, rust, b"IO_SLICE_BYTES", l.io_slice)?;
        l.startup = time(c, rust, b"STARTUP_TIMEOUT", l.startup)?;
        l.operation = time(c, rust, b"OPERATION_LIFETIME", l.operation)?;
        l.idle = time(c, rust, b"CONNECTION_IDLE_TIMEOUT", l.idle)?;
        l.lifetime = time(c, rust, b"SOURCE_LIFETIME", l.lifetime)?;
        l.close_grace = time(c, rust, b"CLOSE_GRACE", l.close_grace)?;
        // The application/TLS Profile (Raw versus Http3) is separate from
        // the selected PILS identity and public HELLO signature interpretation.
        l.identity_profile = gnunet_pils::Profile::configured(
            c.get(b"PILS", b"PROFILE"),
            c.get(rust, b"PILS_PROFILE"),
        )?;
        l.validate()?;
        if l.backend.bidi < 2
            || l.backend.receive_bytes < l.backend.stream_bytes
            || l.backend.stream_bytes == 0
            || l.backend.send_bytes == 0
            || l.backend.initial_bytes == 0
            || l.backend.idle.is_zero()
        {
            return Err("invalid QUIC backend windows".into());
        }
        if profile == Profile::Http3 && l.backend.bidi < u32::try_from(l.h3_polls + 2)? {
            return Err("HTTP3 BIDI_STREAMS must cover H3_POLLS+2".into());
        }
        let frame_pool_bytes = number(c, rust, b"FRAME_POOL_BYTES", 16 * 1024 * 1024)?;
        let nat_addresses = number(c, rust, b"NAT_ADDRESSES", 64)?;
        if frame_pool_bytes == 0
            || frame_pool_bytes > 64 * 1024 * 1024
            || nat_addresses == 0
            || nat_addresses > 65535
        {
            return Err("invalid frame/NAT resource bound".into());
        }
        Ok(Self {
            profile,
            bind,
            pair,
            limits: l,
            frame_pool_bytes,
            nat_addresses,
        })
    }

    pub(crate) fn prepare_tls(
        &self,
    ) -> Result<
        (
            crate::credentials::Tls,
            [Option<gnunet_native::DirectorySync>; 2],
        ),
        Failure,
    > {
        let prepared = credentials::prepare(self.profile, self.pair.as_ref())?;
        Ok((prepared.tls, prepared.directory_sync))
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;
    use gnunet_service_runtime::network::IpFamilies;

    struct CurrentDirectory(PathBuf);

    impl Environment for CurrentDirectory {
        fn variable(&self, _: &[u8]) -> Option<Vec<u8>> {
            None
        }

        fn current_dir(&self) -> std::io::Result<PathBuf> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn configured_nat_sources_apply_the_selected_profile_budget() -> Result<(), Failure> {
        let profile = Profile::Http3;
        let mut config = Configuration::default();
        config.set_value(section(profile), b"BINDTO", Some(b"[::1]:0"))?;
        config.set_value(rust_section(profile), b"NAT_ADDRESSES", Some(b"7"))?;
        let configured = Configured::read(&config, profile)?;
        let clock = std::sync::Arc::new(gnunet_service_runtime::clock::SystemClock);
        let endpoint = |service: &str| {
            EndpointSource::unix_with_clock(std::env::temp_dir().join(service), clock.clone())
        };
        let sources = |nat| Sources {
            transport: endpoint("transport"),
            pils: endpoint("pils"),
            nat,
        };
        assert!(configured.native_sources(sources(None))?.nat.is_none());
        let nat = configured
            .native_sources(sources(Some(endpoint("nat"))))?
            .nat
            .ok_or("configured NAT source was dropped")?;
        assert_eq!(nat.addresses, 7);
        assert_eq!(nat.profiles.request, nat::native_profile()?);
        assert_eq!(nat.profiles.response, nat.profiles.request);
        Ok(())
    }

    #[test]
    fn explicit_native_families_are_shared_by_embedded_and_standalone() -> Result<(), Failure> {
        let environment = CurrentDirectory(std::env::temp_dir());
        for profile in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            assert!(Configured::read_if_bound(&config, profile)?.is_none());
            config.set_value(rust_section(profile), b"BINDTO4", Some(b"127.0.0.1:0"))?;
            config.set_value(rust_section(profile), b"BINDTO6", Some(b"[::1]:0"))?;
            let configured = Configured::read_if_bound(&config, profile)?.ok_or("missing binds")?;
            let standalone = Configured::read_standalone(&config, profile, &environment)?;
            assert!(configured.bind.addresses().eq(standalone.bind.addresses()));
            assert!(
                standalone
                    .bind
                    .addresses()
                    .eq(["127.0.0.1:0".parse()?, "[::1]:0".parse()?])
            );
            config.set_value(section(profile), b"DISABLE_V6", Some(b"YES"))?;
            assert!(Configured::read_if_bound(&config, profile).is_err());
            assert!(Configured::read_standalone(&config, profile, &environment).is_err());
            config.set_value(section(profile), b"DISABLE_V6", None)?;
            config.set_value(section(profile), b"BINDTO", Some(b"127.0.0.2:0"))?;
            assert!(Configured::read_if_bound(&config, profile).is_err());
            assert!(Configured::read_standalone(&config, profile, &environment).is_err());
            config.set_value(rust_section(profile), b"BINDTO4", None)?;
            config.set_value(rust_section(profile), b"BINDTO6", None)?;
            let standalone = Configured::read_standalone(&config, profile, &environment)?;
            assert!(standalone.bind.addresses().eq(["127.0.0.2:0".parse()?]));
        }
        Ok(())
    }

    #[test]
    fn standalone_http3_resolves_each_omitted_credential_path() -> Result<(), Failure> {
        let profile = Profile::Http3;
        let section = section(profile);
        let environment = CurrentDirectory(std::env::temp_dir().join("gnunet-http3-settings"));
        let mut config = Configuration::default();
        config.set_value(section, b"BINDTO", Some(b"127.0.0.1:0"))?;
        for (key, certificate) in [
            (None, None),
            (Some("configured.key"), None),
            (None, Some("configured.crt")),
            (Some("configured.key"), Some("configured.crt")),
        ] {
            config.set_value(section, b"KEY_FILE", key.map(str::as_bytes))?;
            config.set_value(section, b"CERT_FILE", certificate.map(str::as_bytes))?;
            let pair = Configured::read_standalone(&config, profile, &environment)?
                .pair
                .ok_or("standalone HTTP/3 omitted its transport credential pair")?;
            if pair.key != environment.0.join(key.unwrap_or("https.key"))
                || pair.certificate != environment.0.join(certificate.unwrap_or("https.crt"))
            {
                return Err(
                    "standalone HTTP/3 did not preserve credential filename selection".into(),
                );
            }
        }
        config.set_value(section, b"KEY_FILE", Some(b"https.crt"))?;
        config.set_value(section, b"CERT_FILE", None)?;
        if Configured::read_standalone(&config, profile, &environment).is_ok() {
            return Err("standalone HTTP/3 accepted a key at the default certificate path".into());
        }
        Ok(())
    }

    #[test]
    fn embedded_and_raw_credentials_do_not_inherit_http3_program_defaults() -> Result<(), Failure> {
        let environment = CurrentDirectory(std::env::temp_dir().join("gnunet-embedded-settings"));
        let mut config = Configuration::default();
        for profile in [Profile::Http3, Profile::Raw] {
            let section = section(profile);
            let read = |config: &Configuration| match profile {
                Profile::Http3 => Configured::read_with_environment(config, profile, &environment),
                Profile::Raw => Configured::read_standalone(config, profile, &environment),
            };
            config.set_value(section, b"BINDTO", Some(b"127.0.0.1:0"))?;
            if read(&config)?.pair.is_some() {
                return Err("implicit credential path outside standalone HTTP/3".into());
            }
            config.set_value(section, b"KEY_FILE", Some(b"configured.key"))?;
            if read(&config).is_ok() {
                return Err(
                    "incomplete credential paths outside standalone HTTP/3 accepted".into(),
                );
            }
        }
        Ok(())
    }

    #[test]
    fn disable_v6_selects_wildcard_family_and_preserves_explicit_bind() -> Result<(), Failure> {
        for profile in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            config.set_value(section(profile), b"BINDTO", Some(b"0"))?;
            assert_eq!(
                Configured::read(&config, profile)?.bind,
                BindPlan::Available {
                    port: 0,
                    families: IpFamilies::Both,
                }
            );
            config.set_value(section(profile), b"DISABLE_V6", Some(b"YES"))?;
            let wildcard = Configured::read(&config, profile)?.bind;
            assert!(wildcard.addresses().eq(["0.0.0.0:0".parse()?]));
            config.set_value(section(profile), b"BINDTO", Some(b"[::1]:0"))?;
            let explicit = Configured::read(&config, profile)?.bind;
            assert!(explicit.addresses().eq(["[::1]:0".parse()?]));
        }
        Ok(())
    }

    #[test]
    fn shared_quic_http3_settings_keep_identity_profile_distinct_from_application_alpn()
    -> Result<(), Failure> {
        for application in [Profile::Raw, Profile::Http3] {
            let mut config = Configuration::default();
            config.set_value(section(application), b"BINDTO", Some(b"127.0.0.1:0"))?;
            assert_eq!(
                Configured::read(&config, application)?
                    .limits
                    .identity_profile,
                gnunet_pils::Profile::Reference029
            );
            config.set_value(b"PILS", b"PROFILE", Some(b"deterministic"))?;
            let selected = Configured::read(&config, application)?;
            assert_eq!(selected.profile, application);
            assert_eq!(
                selected.limits.identity_profile,
                gnunet_pils::Profile::ReferenceDeterministic
            );
            config.set_value(
                rust_section(application),
                b"PILS_PROFILE",
                Some(b"reference-0.29.1"),
            )?;
            let failure = Configured::read(&config, application)
                .err()
                .ok_or("incoherent QUIC identity profile admitted")?;
            assert_eq!(
                failure.downcast_ref::<gnunet_types::Error>(),
                Some(&gnunet_types::Error::Conflict)
            );
            config.set_value(
                rust_section(application),
                b"PILS_PROFILE",
                Some(b"deterministic"),
            )?;
            let selected = Configured::read(&config, application)?;
            assert_eq!(selected.profile, application);
            assert_eq!(
                selected.limits.identity_profile,
                gnunet_pils::Profile::ReferenceDeterministic
            );
        }
        Ok(())
    }
}

use super::{Error, Host, Settings, SslMode, trust::Trust};
use gnunet_config::Configuration;
use std::{net::Ipv4Addr, path::Path, time::Duration};

#[test]
fn stock_and_keyword_configs_select_the_local_server() -> Result<(), Box<dyn std::error::Error>> {
    for conninfo in [&b"postgres:///gnunet"[..], b"dbname=gnunet"] {
        let mut config = Configuration::default();
        config.set_value(b"datastore-postgres", b"CONFIG", Some(conninfo))?;
        let settings = Settings::read(&config, b"datastore-postgres")?;
        assert_eq!(settings.config().get_dbname(), Some("gnunet"));
        #[cfg(unix)]
        {
            assert_eq!(settings.config().get_hosts(), &[Host::Unix("/tmp".into())]);
            assert_eq!(settings.config().get_ssl_mode(), SslMode::Disable);
        }
        #[cfg(not(unix))]
        {
            assert_eq!(
                settings.config().get_hosts(),
                &[Host::Tcp("localhost".into())]
            );
            assert_eq!(settings.config().get_ssl_mode(), SslMode::Prefer);
        }
    }
    Ok(())
}

#[test]
fn transport_address_preserves_server_identity() -> Result<(), Error> {
    let bound = Duration::from_millis(250);
    let config = Settings::parse(
        b"host=db.example hostaddr=192.0.2.10 sslmode=require connect_timeout=300",
        bound,
        None,
    )?;
    assert_eq!(
        config.config().get_hosts(),
        &[Host::Tcp("db.example".into())]
    );
    assert_eq!(
        config.config().get_hostaddrs(),
        &[Ipv4Addr::new(192, 0, 2, 10)]
    );
    assert_eq!(config.config().get_ssl_mode(), SslMode::Require);
    assert_eq!(config.operation_timeout(), bound);
    assert_eq!(config.config().get_connect_timeout(), Some(&bound));

    let ip = Settings::parse(b"hostaddr=192.0.2.10 sslmode=require", bound, None)?;
    assert_eq!(ip.config().get_hosts(), &[Host::Tcp("192.0.2.10".into())]);
    Ok(())
}

#[test]
fn verify_full_selects_one_private_root_and_preserves_the_server_identity() -> Result<(), Error> {
    let (root, keyword_root, uri_root) = if cfg!(windows) {
        (
            r"C:\ca root\bundle.pem",
            r"C:\\ca root\\bundle.pem",
            "C%3A%5Cca%20root%5Cbundle.pem",
        )
    } else {
        (
            "/ca root/bundle.pem",
            "/ca root/bundle.pem",
            "%2Fca%20root%2Fbundle.pem",
        )
    };
    for conninfo in [
        format!(
            "host=db.example hostaddr=192.0.2.10 dbname=gnunet \
             password='do-not-echo sslmode=disable' sslmode='verify-full' sslrootcert='{keyword_root}'"
        ),
        format!(
            "postgresql://operator:do-not-echo%20sslmode%3Ddisable@db.example/gnunet?\
             hostaddr=192.0.2.10&sslmode=verify%2Dfull&sslrootcert={uri_root}"
        ),
    ] {
        let settings = Settings::parse(conninfo.as_bytes(), Duration::from_secs(1), None)?;
        let config = settings.config();
        assert_eq!(config.get_hosts(), &[Host::Tcp("db.example".into())]);
        assert_eq!(config.get_hostaddrs(), &[Ipv4Addr::new(192, 0, 2, 10)]);
        assert_eq!(config.get_dbname(), Some("gnunet"));
        assert_eq!(
            config.get_password(),
            Some(b"do-not-echo sslmode=disable".as_slice())
        );
        assert_eq!(config.get_ssl_mode(), SslMode::Require);
        assert!(
            matches!(&settings.tls, Some(Trust::File(path)) if path.as_ref() == Path::new(root))
        );
        let debug = format!("{settings:?}");
        assert!(!debug.contains("do-not-echo"));
        assert!(!debug.contains("bundle.pem"));
    }
    Ok(())
}

#[test]
fn verify_full_uses_the_user_ca_file_unless_a_file_is_configured()
-> Result<(), Box<dyn std::error::Error>> {
    let conninfo = b"host=db.example sslmode=verify-full";
    let bound = Duration::from_secs(1);
    let settings = Settings::parse(conninfo, bound, None)?;
    assert_eq!(settings.config().get_ssl_mode(), SslMode::Require);
    assert!(matches!(&settings.tls, Some(Trust::UserDefault)));

    let root = std::env::current_dir()?.join("private-root.pem");
    let settings = Settings::parse(conninfo, bound, Some(root.clone()))?;
    assert!(matches!(
        &settings.tls,
        Some(Trust::File(path)) if path.as_ref() == root.as_path()
    ));
    Ok(())
}

#[test]
fn verify_full_does_not_fall_back_when_the_root_file_is_unusable()
-> Result<(), Box<dyn std::error::Error>> {
    let settings = Settings::parse(
        b"host=db.example sslmode=verify-full",
        Duration::from_secs(1),
        Some(std::env::current_dir()?),
    )?;
    let runtime = tokio::runtime::Builder::new_current_thread().build()?;
    assert!(matches!(
        runtime.block_on(settings.tls()),
        Err(Error::TrustRoots)
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_full_does_not_load_tls_for_a_unix_socket() -> Result<(), Error> {
    let bound = Duration::from_secs(1);
    let settings = Settings::parse(b"host=/tmp sslmode=verify-full", bound, None)?;
    assert_eq!(settings.config().get_hosts(), &[Host::Unix("/tmp".into())]);
    assert_eq!(settings.config().get_ssl_mode(), SslMode::Disable);
    assert!(settings.tls.is_none());

    assert!(matches!(
        Settings::parse(b"host=/tmp,db.example sslmode=verify-full", bound, None),
        Err(Error::TlsPolicy)
    ));
    Ok(())
}

#[test]
fn policy_rejects_incompatible_options() {
    let bound = Duration::from_secs(1);
    assert!(matches!(
        Settings::parse(
            b"host=db.example sslmode=disable",
            bound,
            Some("root.pem".into())
        ),
        Err(Error::TlsPolicy)
    ));
    assert!(matches!(
        Settings::parse(b"host=db.example sslnegotiation=direct", bound, None),
        Err(Error::TlsPolicy)
    ));
    assert!(matches!(
        Settings::parse(b"host=a,b hostaddr=192.0.2.10", bound, None),
        Err(Error::Endpoints)
    ));
}

#[test]
fn verify_full_rejects_ambiguous_trust_and_needs_a_reference_host() {
    let bound = Duration::from_secs(1);
    for (conninfo, legacy_root) in [
        (
            "host=db.example password=do-not-echo sslmode=verify-full sslrootcert=hidden-root.pem",
            Some("legacy-root.pem".into()),
        ),
        (
            "hostaddr=192.0.2.10 password=do-not-echo sslmode=verify-full sslrootcert=hidden-root.pem",
            None,
        ),
        (
            "host=db.example password=do-not-echo sslmode=verify-full sslrootcert=system",
            None,
        ),
    ] {
        let result = Settings::parse(conninfo.as_bytes(), bound, legacy_root);
        assert!(matches!(result, Err(Error::TlsPolicy)), "{result:?}");
        let debug = format!("{result:?}");
        for secret in ["do-not-echo", "hidden-root.pem", "legacy-root.pem"] {
            assert!(!debug.contains(secret));
        }
    }
}

#[test]
fn verify_ca_stays_unsupported_without_echoing_credentials() {
    let result = Settings::parse(
        b"postgres://operator:do-not-echo@db.example/db?sslmode=verify-ca",
        Duration::from_secs(1),
        None,
    );
    assert!(matches!(result, Err(Error::ConnectionString)));
    assert!(!format!("{result:?}").contains("do-not-echo"));
}

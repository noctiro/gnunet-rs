use super::*;
use std::{path::Path, time::Duration};

#[test]
fn keyword_projection_preserves_driver_options_and_decodes_paths() -> Result<(), Error> {
    let (config, tls) = parse(
        r"host=db.example user=operator tcp_user_timeout=250 password='sslmode=disable it\'s \\ quoted' sslmode = 'verify\-full' sslrootcert='/db roots/a\'b\\c.pem'",
    )?;
    assert_eq!(config.get_user(), Some("operator"));
    assert_eq!(
        config.get_tcp_user_timeout().copied(),
        Some(Duration::from_millis(250))
    );
    assert_eq!(
        config.get_password(),
        Some(b"sslmode=disable it's \\ quoted".as_slice()),
    );
    assert_eq!(config.get_ssl_mode(), SslMode::Require);
    assert!(tls.verify_full);
    assert_eq!(
        tls.root_cert.as_deref(),
        Some(Path::new("/db roots/a'b\\c.pem"))
    );
    Ok(())
}

#[test]
fn uri_projection_respects_percent_escapes_and_literal_plus() -> Result<(), Error> {
    let (config, tls) = parse(concat!(
        "postgresql://operator:do%2Bnot%40log@db1,db2/db?",
        "%73slmode=verify%2Dfull&sslrootcert=%2Ftrust%2FA+B%20C%26D.pem",
        "&application_name=worker+one",
    ))?;
    assert_eq!(config.get_hosts().len(), 2);
    assert_eq!(config.get_password(), Some(b"do+not@log".as_slice()));
    assert_eq!(config.get_application_name(), Some("worker+one"));
    assert_eq!(config.get_ssl_mode(), SslMode::Require);
    assert!(tls.verify_full);
    assert_eq!(
        tls.root_cert.as_deref(),
        Some(Path::new("/trust/A+B C&D.pem"))
    );
    Ok(())
}

#[test]
fn uri_body_at_signs_do_not_become_credentials() -> Result<(), Error> {
    let (config, tls) = parse(concat!(
        "postgres://db.example/db@v1?sslmode=verify-full",
        "&sslrootcert=/roots/db@v1.pem&application_name=worker@source",
    ))?;
    assert_eq!(config.get_user(), None);
    assert_eq!(config.get_dbname(), Some("db@v1"));
    assert_eq!(config.get_application_name(), Some("worker@source"));
    assert!(tls.verify_full);
    assert_eq!(
        tls.root_cert.as_deref(),
        Some(Path::new("/roots/db@v1.pem"))
    );
    Ok(())
}

#[test]
fn final_tls_options_win_and_ordinary_modes_stay_with_driver() -> Result<(), Error> {
    let (config, tls) = parse(concat!(
        "postgres://db.example/db?sslmode=verify-full",
        "&sslrootcert=old.pem&sslmode=disable&sslrootcert=&password=why?",
    ))?;
    assert_eq!(config.get_ssl_mode(), SslMode::Disable);
    assert_eq!(config.get_password(), Some(b"why?".as_slice()));
    assert!(!tls.verify_full);
    assert_eq!(tls.root_cert, None);

    let (config, tls) = parse(
        r"sslmode=require sslrootcert=old.pem sslmode=verify-full sslrootcert=new\ root.pem",
    )?;
    assert_eq!(config.get_ssl_mode(), SslMode::Require);
    assert!(tls.verify_full);
    assert_eq!(tls.root_cert.as_deref(), Some(Path::new("new root.pem")));
    Ok(())
}

#[test]
fn malformed_tls_options_and_unsupported_driver_options_are_redacted() {
    for input in [
        "postgres://operator:secret@db/db?sslmode=verify-full&sslrootcert=bad%GG",
        "postgres://operator:secret@db/db?sslmode=verify-full&sslrootcert=bad%",
        "postgres://operator:secret@db/db?sslmode=verify-full&sslrootcert=bad%00",
        "password=secret sslmode=verify-full sslrootcert='no closing quote",
        "password=secret sslmode=verify-full sslmode=bad",
        "password=secret sslmode=verify-full unsupported_option=yes",
    ] {
        assert!(matches!(parse(input), Err(Error::ConnectionString)));
    }
}

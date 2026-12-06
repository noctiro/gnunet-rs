//! Numeric-only source endpoint collection and complete capacity boundaries.
use gnunet_arm_service_host::addresses::{Address, Addresses, Diagnostic, Error};
use gnunet_config::{Configuration, Environment};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};
type TestResult = Result<(), Box<dyn std::error::Error>>;

struct Env;
#[cfg(unix)]
const FIXTURE_ROOT: &str = "/addresses-test";
#[cfg(windows)]
const FIXTURE_ROOT: &str = r"C:\addresses-test";
const SOCKET_NAME: &str = "service.sock";

impl Environment for Env {
    fn variable(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok(PathBuf::from(FIXTURE_ROOT))
    }
}
fn put(c: &mut Configuration, key: &[u8], value: &[u8]) -> Result<(), gnunet_config::Error> {
    c.set_value(b"svc", key, Some(value))
}
fn v4() -> Result<Configuration, gnunet_config::Error> {
    let mut c = Configuration::default();
    put(&mut c, b"DISABLEV6", b"YES")?;
    Ok(c)
}
#[test]
fn malformed_port_is_zero_but_range_and_boolean_are_fatal() -> TestResult {
    let mut c = v4()?;
    put(&mut c, b"UNIXPATH", SOCKET_NAME.as_bytes())?;
    put(&mut c, b"PORT", b"not-port")?;
    let a = Addresses::from_config(&c, b"svc", &Env, 4)?;
    assert_eq!(a.diagnostics, vec![Diagnostic::InvalidPort]);
    assert_eq!(a.addresses.len(), 1);
    put(&mut c, b"PORT", b"65536")?;
    assert!(matches!(
        Addresses::from_config(&c, b"svc", &Env, 4),
        Err(Error::Port)
    ));
    put(&mut c, b"PORT", b"42")?;
    put(&mut c, b"DISABLEV6", b"maybe")?;
    assert!(matches!(
        Addresses::from_config(&c, b"svc", &Env, 4),
        Err(Error::Configuration(_))
    ));
    Ok(())
}
#[test]
fn native_numeric_input_has_exact_family_protocol_and_source_order() -> TestResult {
    let mut c = v4()?;
    put(&mut c, b"PORT", b"12345")?;
    put(&mut c, b"BINDTO", b"127.0.0.1")?;
    put(&mut c, b"UNIXPATH", SOCKET_NAME.as_bytes())?;
    let a = Addresses::from_config(&c, b"svc", &Env, 8)?;
    let (first, rest) = a.addresses.split_first().ok_or("missing Unix address")?;
    assert_eq!(
        first,
        &Address::Unix(PathBuf::from(FIXTURE_ROOT).join(SOCKET_NAME))
    );
    assert!(!rest.is_empty(), "numeric bind must include a TCP address");
    assert!(
        rest.iter()
            .all(|a| *a == Address::Tcp(SocketAddr::from((Ipv4Addr::LOCALHOST, 12345))))
    );
    assert!(matches!(
        Addresses::from_config(&c, b"svc", &Env, 1),
        Err(Error::Capacity)
    ));
    put(&mut c, b"BINDTO", b"::1")?;
    assert!(
        matches!(
            Addresses::from_config(&c, b"svc", &Env, 8),
            Err(Error::Resolution(_))
        ),
        "native AF_INET failure rejects entire list including Unix"
    );
    Ok(())
}
#[test]
fn no_endpoint_and_zero_port_do_not_invent_ephemeral_listener() -> TestResult {
    let mut c = v4()?;
    put(&mut c, b"PORT", b"0")?;
    assert!(matches!(
        Addresses::from_config(&c, b"svc", &Env, 8),
        Err(Error::NoAddress)
    ));
    put(&mut c, b"PORT", b"34567")?;
    let a = Addresses::from_config(&c, b"svc", &Env, 8)?;
    assert_eq!(
        a.addresses,
        vec![Address::Tcp(SocketAddr::from((
            Ipv4Addr::UNSPECIFIED,
            34567
        )))]
    );
    assert!(matches!(
        Addresses::from_config(&c, b"svc", &Env, 0),
        Err(Error::Capacity)
    ));
    Ok(())
}
#[test]
fn unix_only_does_not_resolve_an_irrelevant_bindto() -> TestResult {
    let mut c = v4()?;
    put(&mut c, b"UNIXPATH", SOCKET_NAME.as_bytes())?;
    put(&mut c, b"BINDTO", b"\xff\xfe")?;
    let a = Addresses::from_config(&c, b"svc", &Env, 1)?;
    assert_eq!(a.addresses.len(), 1);
    Ok(())
}

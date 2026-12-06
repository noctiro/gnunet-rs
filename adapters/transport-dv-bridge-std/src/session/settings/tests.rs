use super::{Configuration, Failure, Policy, SECTION, Timing};
use std::{path::Path, time::Duration};

#[test]
fn standalone_uses_data_home_and_explicit_store_takes_precedence() -> Result<(), Failure> {
    let mut c = Configuration::default();
    let data = Path::new(if cfg!(windows) { r"C:\state" } else { "/state" });
    c.set_value(
        b"PATHS",
        b"GNUNET_DATA_HOME",
        Some(data.as_os_str().as_encoded_bytes()),
    )?;
    let stamp = data.join("stamps");
    let fallback = data.join("node-dv");
    let operation = Timing::default().operation;
    assert_eq!(
        Policy::read(&c, &stamp, operation)?.store,
        data.join("transport-rust-dv")
    );
    assert_eq!(
        Policy::read_with_default(&c, &stamp, fallback.clone(), operation)?.store,
        fallback
    );

    c.set_value(SECTION, b"DV_STORE", Some(b"$GNUNET_DATA_HOME/selected-dv"))?;
    assert_eq!(
        Policy::read_with_default(&c, &stamp, fallback.clone(), operation)?.store,
        data.join("selected-dv")
    );

    for bad in [
        b"dv".as_slice(),
        b"$GNUNET_DATA_HOME/stamps/dv",
        b"$GNUNET_DATA_HOME/tmp/../stamps",
    ] {
        c.set_value(SECTION, b"DV_STORE", Some(bad))?;
        assert!(
            Policy::read_with_default(&c, &stamp, fallback.clone(), operation).is_err(),
            "invalid root {bad:?}"
        );
    }
    Ok(())
}

#[test]
fn configured_timing_rejects_unbounded_budgets() -> Result<(), Failure> {
    let mut c = Configuration::default();
    c.deserialize(
        b"[transport-rust]\nPILS_RETIREMENT = 16 ms\nOPERATION_LIFETIME = 90 s\n",
        None,
    )?;
    let timing = Timing::read(&c)?;
    assert_eq!(timing.retirement, Duration::from_millis(16));
    assert_eq!(timing.operation, Duration::from_secs(90));
    for rejected in [
        b"0 s".as_slice(),
        b"forever",
        b"-3 ms",
        b"18446744073709551615 s",
    ] {
        c.set_value(SECTION, b"PILS_RETIREMENT", Some(rejected))?;
        assert!(Timing::read(&c).is_err(), "invalid timing {rejected:?}");
    }
    Ok(())
}

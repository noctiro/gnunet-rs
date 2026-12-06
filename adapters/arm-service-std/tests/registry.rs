//! Source-shaped configuration snapshots; no listener or process is created.
use gnunet_arm_service_host::registry::{Error, Limits, Recipe, Registry};
use gnunet_config::{BinaryPathCache, Configuration, Environment, ProjectData};
use std::{io, path::PathBuf};
struct Env;
impl Environment for Env {
    fn variable(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn current_dir(&self) -> io::Result<PathBuf> {
        Ok(std::env::temp_dir())
    }
}
fn put(c: &mut Configuration, s: &[u8], k: &[u8], v: &[u8]) -> Result<(), gnunet_config::Error> {
    c.set_value(s, k, Some(v))
}
fn build(c: &Configuration) -> Result<Registry, Error> {
    Registry::from_config(
        c,
        &Env,
        &ProjectData::default(),
        &mut BinaryPathCache::new(),
        Limits::default(),
    )
}
fn service(c: &mut Configuration, name: &[u8]) -> Result<(), gnunet_config::Error> {
    put(c, name, b"BINARY", b"/owned/example")?;
    put(c, name, b"TYPE", b"SIMPLE")
}
#[test]
fn all_services_remain_registered_and_head_insertion_order_is_preserved() -> Result<(), Error> {
    let mut c = Configuration::default();
    service(&mut c, b"first")?;
    service(&mut c, b"second")?;
    let registry = build(&c)?;
    assert_eq!(
        registry
            .services()
            .iter()
            .map(|s| s.name.as_slice())
            .collect::<Vec<_>>(),
        vec![b"first".as_slice(), b"second".as_slice()]
    );
    assert!(registry.services().iter().all(|s| !s.immediate && !s.bind));
    assert_eq!(registry.specs().len(), 2);
    Ok(())
}
#[test]
fn category_absence_yes_no_and_invalid_follow_source_selection() -> Result<(), Error> {
    let mut c = Configuration::default();
    service(&mut c, b"system")?;
    service(&mut c, b"user")?;
    put(&mut c, b"user", b"RUN_PER_USER", b"YES")?;
    assert_eq!(
        build(&c)?.services().len(),
        2,
        "both categories enabled by default"
    );
    put(&mut c, b"arm", b"START_SYSTEM_SERVICES", b"YES")?;
    assert!(
        matches!(build(&c)?.services(), [service] if service.name == b"system"),
        "only system services selected"
    );
    put(&mut c, b"arm", b"START_SYSTEM_SERVICES", b"NO")?;
    assert!(matches!(build(&c), Err(Error::Categories)));
    put(&mut c, b"arm", b"START_USER_SERVICES", b"YES")?;
    assert!(
        matches!(build(&c)?.services(), [service] if service.name == b"user"),
        "only user services selected"
    );
    put(&mut c, b"arm", b"START_USER_SERVICES", b"maybe")?;
    assert!(matches!(build(&c), Err(Error::Categories)));
    Ok(())
}
#[test]
fn immediate_noarmbind_and_ondemand_branching_retains_nonlisteners() -> Result<(), Error> {
    let mut c = Configuration::default();
    service(&mut c, b"s")?;
    put(&mut c, b"s", b"NOARMBIND", b"YES")?;
    put(&mut c, b"s", b"START_ON_DEMAND", b"YES")?;
    assert!(
        matches!(build(&c)?.services(), [service] if service.bind),
        "NOARMBIND is ignored outside immediate startup"
    );
    put(&mut c, b"s", b"IMMEDIATE_START", b"YES")?;
    assert!(matches!(build(&c)?.services(), [service] if service.immediate && !service.bind));
    put(&mut c, b"s", b"NOARMBIND", b"NO")?;
    assert!(matches!(build(&c)?.services(), [service] if service.immediate && service.bind));
    Ok(())
}
#[test]
fn simple_filename_argv0_options_and_global_substitution_are_source_exact() -> Result<(), Error> {
    let mut c = Configuration::default();
    service(&mut c, b"svc")?;
    put(&mut c, b"arm", b"GLOBAL_PREFIX", b"/owned/wrapper")?;
    put(&mut c, b"arm", b"GLOBAL_POSTFIX", b"--name={}")?;
    put(&mut c, b"svc", b"OPTIONS", b"alpha beta")?;
    let r = build(&c)?;
    let recipe = r.services().first().map(|s| &s.recipe);
    assert!(
        matches!(recipe, Some(Recipe::Simple { filename, argv0, options })
            if filename == "/owned/wrapper" && argv0 == "/owned/example" && options == "--name=svc alpha beta"),
        "unexpected wrapped recipe: {recipe:?}"
    );
    let mut c = Configuration::default();
    service(&mut c, b"s")?;
    put(&mut c, b"s", b"OPTIONS", b"alpha beta")?;
    let r = build(&c)?;
    let recipe = r.services().first().map(|s| &s.recipe);
    assert!(
        matches!(recipe, Some(Recipe::Simple { filename, options, .. })
            if filename.is_empty() && options == " alpha beta"),
        "empty prefix must be retained for spawn precheck: {recipe:?}"
    );
    Ok(())
}
#[test]
fn caller_capacity_rejects_complete_registry_and_recursive_substitutions() -> Result<(), Error> {
    let mut c = Configuration::default();
    service(&mut c, b"s")?;
    let result = Registry::from_config(
        &c,
        &Env,
        &ProjectData::default(),
        &mut BinaryPathCache::new(),
        Limits {
            services: 0,
            ..Limits::default()
        },
    );
    assert!(matches!(result, Err(Error::Capacity)));
    let mut c = Configuration::default();
    service(&mut c, b"{}")?;
    put(&mut c, b"arm", b"GLOBAL_POSTFIX", b"{}")?;
    let result = Registry::from_config(
        &c,
        &Env,
        &ProjectData::default(),
        &mut BinaryPathCache::new(),
        Limits {
            substitutions: 4,
            ..Limits::default()
        },
    );
    assert!(matches!(result, Err(Error::Capacity)));
    Ok(())
}

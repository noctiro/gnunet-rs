//! Refused prepared claims preserve independent local publication facts.
use super::*;

fn advertised(address: SocketAddr) -> Result<PortableEndpoint, Fault> {
    PortableEndpoint::new(address)
}

#[test]
fn refused_snapshot_preserves_claims_and_original_write_facts() -> Result<(), crate::Cause> {
    let original = advertised("192.0.2.1:2086".parse()?)?;
    let replacement = advertised("192.0.2.2:2086".parse()?)?;
    let mut owner = Addresses::new(4, Duration::from_secs(30))?;
    owner
        .prepare_interfaces([original], &mut |_| Ok(2))?
        .commit();
    owner.row(original, 2)?;
    // The fully written ADD remains owned by the original TRANSPORT stream.
    owner.rows[0].submitted = true;
    drop(owner.prepare_interfaces([replacement], &mut |_| Ok(3))?);
    let refused = match owner.prepare_interfaces([replacement, original], &mut |address| {
        if address == original.address() {
            Err(io::Error::other("fixture classifier failed"))
        } else {
            Ok(3)
        }
    }) {
        Err(Failure::Network(error)) => error.to_string() == "fixture classifier failed",
        _ => false,
    };
    assert!(refused, "expected original classification refusal");
    assert_eq!(owner.claims.len(), 1);
    assert_eq!(owner.claims[0].address, original);
    assert!(owner.rows[0].submitted);
    assert!(owner.idle());

    owner
        .prepare_interfaces([replacement], &mut |_| Ok(3))?
        .commit();
    assert_eq!(owner.claims.len(), 1);
    assert_eq!(owner.claims[0].address, replacement);
    assert_eq!(owner.rows[0].address, original);
    assert!(owner.rows[0].submitted);
    assert_eq!(owner.report().remove_written, 0);
    assert!(!owner.idle(), "the old address still needs withdrawal");
    Ok(())
}

#[test]
fn local_ipv6_routing_metadata_never_consumes_publication_capacity() -> Result<(), crate::Cause> {
    use std::net::{Ipv6Addr, SocketAddrV6};

    let mut owner = Addresses::new(1, Duration::from_secs(30))?;
    let link: Ipv6Addr = "fe80::42".parse()?;
    let global: Ipv6Addr = "2001:db8::42".parse()?;
    let expected = SocketAddrV6::new(global, 2086, 0, 0).into();
    owner.replace_interfaces(
        &[
            SocketAddrV6::new(link, 2086, 0, 7).into(),
            SocketAddrV6::new(link, 2086, 0, 0).into(),
            SocketAddrV6::new(global, 2086, 0, 7).into(),
            SocketAddrV6::new(global, 2086, 1, 0).into(),
            expected,
        ],
        &mut |endpoint| {
            assert_eq!(endpoint, expected);
            Ok(3)
        },
    )?;
    assert_eq!(owner.claims.len(), 1);
    assert_eq!(owner.claims[0].address.address(), expected);
    Ok(())
}

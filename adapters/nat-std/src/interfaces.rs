//! Actual interface acquisition and publication; incomplete native scans never
//! become a successful empty snapshot or synthesize mass address removals.
use crate::Error;
use gnunet_nat::address::{Advertised, SocketAddress};
use gnunet_wire::official::nat::AddressClass;
/// One real bounded complete scan. No timer/task/socket or route is created.
pub fn snapshot(limits: gnunet_native::interfaces::Limits) -> Result<Vec<Advertised>, Error> {
    let rows = gnunet_native::interfaces::snapshot(limits)?;
    let mut addresses = Vec::new();
    addresses
        .try_reserve_exact(rows.len())
        .map_err(|_| gnunet_types::Error::Capacity)?;
    for row in rows {
        if !row.is_up() {
            continue;
        }
        let Some(value) =
            Advertised::interface(SocketAddress::from(row.address), AddressClass::LAN)
        else {
            continue;
        };
        if !addresses.contains(&value) {
            addresses.push(value);
        }
    }
    Ok(addresses)
}

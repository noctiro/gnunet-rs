//! Complete interface claims prepared before any live publication state changes.
use super::*;

#[must_use = "Commit after every dependent snapshot projection succeeds, or drop to retain original claims"]
pub(crate) struct InterfaceUpdate<'addresses, 'nat> {
    owner: &'addresses mut Addresses<'nat>,
    claims: Vec<Claim<'nat>>,
}

impl InterfaceUpdate<'_, '_> {
    /// Commit the prepared claims without changing existing write receipts.
    pub fn commit(self) {
        self.owner.claims = self.claims;
    }
}
impl<'nat> Addresses<'nat> {
    /// Revoke the expired interface source without discarding independent NAT
    /// claims or the original publication rows and their write receipts.
    pub fn retire_interfaces(&mut self) {
        self.claims
            .retain(|claim| claim.origin != Origin::Interface);
    }

    /// Prepare the entire interface replacement without changing claims, local
    /// publication receipts or original NAT callback ownership.
    pub fn prepare_interfaces(
        &mut self,
        addresses: impl IntoIterator<Item = PortableEndpoint>,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<InterfaceUpdate<'_, 'nat>, Failure> {
        if self.report.closing {
            return Err(Fault::Closed.into());
        }
        let mut claims = Vec::new();
        claims
            .try_reserve_exact(self.maximum)
            .map_err(|_| Fault::Capacity)?;
        claims.extend(
            self.claims
                .iter()
                .filter(|claim| claim.origin != Origin::Interface)
                .copied(),
        );
        let mut new_rows = 0_u32;
        for address in addresses {
            if claims
                .iter()
                .any(|claim| claim.origin == Origin::Interface && claim.address == address)
            {
                continue;
            }
            if claims.len() == self.maximum {
                return Err(Fault::Capacity.into());
            }
            if !self.rows.iter().any(|row| row.address == address) {
                new_rows = new_rows.checked_add(1).ok_or(Fault::Overflow)?;
            }
            claims.push(Claim {
                origin: Origin::Interface,
                address,
                network: classify(address.address()).map_err(Failure::Network)?,
            });
        }
        self.next_id.checked_add(new_rows).ok_or(Fault::Overflow)?;
        Ok(InterfaceUpdate {
            owner: self,
            claims,
        })
    }
    #[cfg(test)]
    pub fn replace_interfaces(
        &mut self,
        addresses: &[SocketAddr],
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<(), Failure> {
        self.prepare_interfaces(
            addresses
                .iter()
                .copied()
                .filter_map(|address| PortableEndpoint::new(address).ok()),
            classify,
        )?
        .commit();
        Ok(())
    }
}

#[cfg(test)]
mod tests;

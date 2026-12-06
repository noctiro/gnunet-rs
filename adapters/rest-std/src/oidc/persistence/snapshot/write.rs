//! Freeze the selected rows before handing serialization to the disk worker.

use super::{
    super::{Change, Material, wall_now},
    MAGIC,
};
use crate::{
    Error,
    oidc::{Access, Grant, IssuedGrant, Issuer, Provider},
};
use gnunet_resources::try_reserve_bounded;
use gnunet_snapshot_host::backend::Body;
use gnunet_types::Error as Fault;
use std::{
    io::{self, Write},
    sync::Arc,
};
use tokio::time::Instant;

struct Image {
    issuer: Arc<Issuer>,
    material: Arc<Material>,
    next: u64,
    now: u64,
    wall: u64,
    grants: Vec<Arc<IssuedGrant>>,
    accesses: Vec<Arc<Access>>,
}

pub(in crate::oidc::persistence) fn prepare(
    provider: &Provider,
    material: &Arc<Material>,
    change: Option<&Change>,
    maximum: usize,
) -> Result<Body, Error> {
    let now = provider
        .clock
        .sample()
        .map_err(Error::Clock)?
        .now
        .as_micros();
    let wall = wall_now()?;
    let native = Instant::now();
    let state = provider.state.borrow();
    let mut grants = Vec::new();
    for (index, slot) in state.grants.iter().enumerate() {
        let candidate = match change {
            Some(Change::Issue { row, grant }) if *row == index => Some(grant),
            Some(Change::Exchange { row, .. }) if *row == index => None,
            _ => slot.as_ref().and_then(Grant::issued),
        };
        if let Some(grant) = candidate.filter(|g| now < g.bound.until && native < g.bound.hard) {
            try_reserve_bounded(&mut grants, state.grants.len(), 1)?;
            grants.push(grant.clone());
        }
    }
    let mut accesses = Vec::new();
    for (index, slot) in state.accesses.iter().enumerate() {
        let candidate = match change {
            Some(Change::Exchange {
                access_row, access, ..
            }) if *access_row == index => Some(access),
            _ => slot.as_ref(),
        };
        if let Some(access) = candidate.filter(|a| now < a.bound.until && native < a.bound.hard) {
            try_reserve_bounded(&mut accesses, state.accesses.len(), 1)?;
            accesses.push(access.clone());
        }
    }
    let image = Image {
        issuer: provider.issuer.clone(),
        material: material.clone(),
        next: state.next,
        now,
        wall,
        grants,
        accesses,
    };
    let mut length = Length(0);
    image.write(&mut length).map_err(|_| Fault::Overflow)?;
    if length.0 > maximum {
        return Err(Fault::Capacity.into());
    }
    Ok(Body::encoded(length.0, move |out| image.write(out)))
}

impl Image {
    fn write(&self, out: &mut (impl Write + ?Sized)) -> io::Result<()> {
        out.write_all(MAGIC)?;
        out.write_all(&u32::from(self.material.tag).to_be_bytes())?;
        out.write_all(&self.next.to_be_bytes())?;
        out.write_all(&self.now.to_be_bytes())?;
        out.write_all(&self.wall.to_be_bytes())?;
        blob(out, self.issuer.url.original())?;
        blob(out, &self.issuer.login_ui)?;
        blob(
            out,
            self.issuer
                .client_secret
                .as_ref()
                .map_or(&[], |secret| secret.as_slice()),
        )?;
        blob(out, &self.material.key)?;
        width(out, self.grants.len())?;
        width(out, self.accesses.len())?;
        for grant in &self.grants {
            out.write_all(&grant.serial.to_be_bytes())?;
            out.write_all(&grant.bound.until.to_be_bytes())?;
            out.write_all(&grant.bound.wall_until.to_be_bytes())?;
            out.write_all(&grant.subject.to_wire())?;
            blob(out, &grant.code)?;
            blob(out, &grant.client)?;
            blob(out, &grant.redirect)?;
        }
        for access in &self.accesses {
            out.write_all(&access.bound.until.to_be_bytes())?;
            out.write_all(&access.bound.wall_until.to_be_bytes())?;
            out.write_all(&access.subject.to_wire())?;
            blob(out, &access.token)?;
        }
        Ok(())
    }
}

fn width(out: &mut (impl Write + ?Sized), n: usize) -> io::Result<()> {
    let n = u32::try_from(n).map_err(|_| io::ErrorKind::InvalidInput)?;
    out.write_all(&n.to_be_bytes())
}

fn blob(out: &mut (impl Write + ?Sized), bytes: &[u8]) -> io::Result<()> {
    width(out, bytes.len())?;
    out.write_all(bytes)
}

struct Length(usize);

impl Write for Length {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

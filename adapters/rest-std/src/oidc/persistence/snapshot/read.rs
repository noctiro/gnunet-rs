//! Decode into the final payload allocations before activating recovered state.

use super::{
    super::{Material, Options, wall_now},
    MAGIC,
};
use crate::{
    Error,
    oidc::{Access, Bound, Grant, ISSUER_FIELD_BYTES, IssuedGrant, Signer, State, equal},
    output::bytes,
};
use gnunet_gnsrecord::{ZONE_WIRE_LEN, ZoneKey};
use gnunet_reclaim::Uri;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_snapshot_host::backend::RecoveryBody;
use gnunet_types::Error as Fault;
use std::{cmp::Ordering, sync::Arc, time::Duration};
use tokio::time::Instant;
use zeroize::Zeroizing;

const GRANT_MIN_BYTES: usize = 3 * size_of::<u64>() + ZONE_WIRE_LEN + 3 * (size_of::<u32>() + 1);
const ACCESS_MIN_BYTES: usize = 2 * size_of::<u64>() + ZONE_WIRE_LEN + size_of::<u32>() + 1;

pub(in crate::oidc::persistence) struct Image {
    material: Material,
    next: u64,
    floor: u64,
    wall_floor: u64,
    grants: Vec<IssuedGrant<Expiry>>,
    accesses: Vec<Access<Expiry>>,
}

struct Expiry {
    until: u64,
    wall_until: u64,
}

pub(in crate::oidc::persistence) fn read(
    body: &mut RecoveryBody<'_>,
    options: &Options<'_>,
) -> Result<Image, Error> {
    if body.remaining() == 0 {
        return Err(Fault::Malformed.into());
    }
    let mut r = Reader(body);
    if r.array::<8>()? != *MAGIC {
        return Err(Fault::Authentication.into());
    }
    let tag = u8::try_from(r.u32()?).map_err(|_| Fault::Malformed)?;
    let next = r.u64()?;
    let floor = r.u64()?;
    let wall_floor = r.u64()?;
    if next == 0 {
        return Err(Fault::TimeUncertain.into());
    }
    let mut scratch = Zeroizing::new([0; ISSUER_FIELD_BYTES]);
    if !r.agrees(options.origin, scratch.as_mut_slice())?
        || !r.agrees(options.login_ui, scratch.as_mut_slice())?
        || !r.agrees(options.client_secret.unwrap_or(&[]), scratch.as_mut_slice())?
    {
        return Err(Fault::Conflict.into());
    }
    let key_len = r.blob_len(options.signer.key_limit())?;
    let material = Material {
        tag,
        key: r.owned(key_len)?,
    };
    if tag != options.signer.tag() {
        return Err(Fault::Conflict.into());
    }
    let grants = r.u32()?;
    let accesses = r.u32()?;
    if grants > options.limits.grants || accesses > options.limits.accesses {
        return Err(Fault::Capacity.into());
    }
    let minimum = grants
        .checked_mul(GRANT_MIN_BYTES)
        .and_then(|n| n.checked_add(accesses.checked_mul(ACCESS_MIN_BYTES)?))
        .ok_or(Fault::Overflow)?;
    if minimum > r.0.remaining() {
        return Err(Fault::Truncated.into());
    }
    let mut image = Image {
        material,
        next,
        floor,
        wall_floor,
        grants: Vec::new(),
        accesses: Vec::new(),
    };
    image
        .grants
        .try_reserve_exact(grants)
        .map_err(|_| Fault::Capacity)?;
    image
        .accesses
        .try_reserve_exact(accesses)
        .map_err(|_| Fault::Capacity)?;
    let mut budget = options.limits.bytes;
    for _ in 0..grants {
        let serial = r.u64()?;
        let bound = r.expiry()?;
        let subject = ZoneKey::from_wire(&r.array::<ZONE_WIRE_LEN>()?)?;
        if serial == 0 || serial >= next {
            return Err(Fault::Malformed.into());
        }
        let code_limit = options
            .limits
            .code
            .bytes
            .checked_mul(2)
            .ok_or(Fault::Overflow)?;
        let code = r.payload(code_limit, &mut budget)?;
        let client = r.payload(options.limits.bytes, &mut budget)?;
        let redirect = r.payload(options.limits.bytes, &mut budget)?;
        Uri::new(&client)?;
        Uri::new(&redirect)?;
        image.grants.push(IssuedGrant {
            serial,
            bound,
            subject,
            code,
            client,
            redirect,
        });
    }
    for _ in 0..accesses {
        let bound = r.expiry()?;
        let subject = ZoneKey::from_wire(&r.array::<ZONE_WIRE_LEN>()?)?;
        let token = r.payload(options.limits.bytes, &mut budget)?;
        image.accesses.push(Access {
            bound,
            subject,
            token,
        });
    }
    if r.0.remaining() != 0 {
        return Err(Fault::Malformed.into());
    }
    Ok(image)
}

impl Image {
    /// Verification of the enclosing file precedes use of its time floors,
    /// signing key and capabilities.
    pub(in crate::oidc::persistence) fn restore(
        self,
        options: &Options<'_>,
        clock: &dyn RuntimeClock,
    ) -> Result<(Signer, Material, State), Error> {
        let anchor = Instant::now();
        let now = clock.sample().map_err(Error::Clock)?.now.as_micros();
        let wall = wall_now()?;
        if now < self.floor || wall < self.wall_floor {
            return Err(Fault::TimeUncertain.into());
        }
        let signer = self.material.signer(&options.signer)?;
        let mut state = State::new(options.limits)?;
        state.next = self.next;
        for (slot, grant) in state.grants.iter_mut().zip(self.grants) {
            let IssuedGrant {
                serial,
                bound,
                subject,
                code,
                client,
                redirect,
            } = grant;
            if let Some(bound) = bound.activate(now, wall, anchor)? {
                *slot = Some(Grant::Issued(Arc::new(IssuedGrant {
                    serial,
                    bound,
                    subject,
                    code,
                    client,
                    redirect,
                })));
            }
        }
        for (slot, access) in state.accesses.iter_mut().zip(self.accesses) {
            let Access {
                bound,
                subject,
                token,
            } = access;
            if let Some(bound) = bound.activate(now, wall, anchor)? {
                *slot = Some(Arc::new(Access {
                    bound,
                    subject,
                    token,
                }));
            }
        }
        validate_unique(&mut state)?;
        Ok((signer, self.material, state))
    }
}

impl Expiry {
    fn activate(self, now: u64, wall: u64, anchor: Instant) -> Result<Option<Bound>, Fault> {
        if self.until <= now || self.wall_until <= wall {
            return Ok(None);
        }
        let remaining = (self.until - now).min(self.wall_until - wall);
        Ok(Some(Bound {
            until: self.until,
            wall_until: self.wall_until,
            hard: anchor
                .checked_add(Duration::from_micros(remaining))
                .ok_or(Fault::Overflow)?,
        }))
    }
}

struct Reader<'body, 'file>(&'body mut RecoveryBody<'file>);

impl Reader<'_, '_> {
    fn read(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        if bytes.len() > self.0.remaining() {
            return Err(Fault::Truncated.into());
        }
        Ok(self.0.read_exact(bytes)?)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.read(&mut bytes)?;
        Ok(bytes)
    }

    fn u32(&mut self) -> Result<usize, Error> {
        usize::try_from(u32::from_be_bytes(self.array()?)).map_err(|_| Fault::Overflow.into())
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn expiry(&mut self) -> Result<Expiry, Error> {
        let until = self.u64()?;
        let wall_until = self.u64()?;
        if until == u64::MAX || wall_until == u64::MAX {
            return Err(Fault::Malformed.into());
        }
        Ok(Expiry { until, wall_until })
    }

    fn blob_len(&mut self, limit: usize) -> Result<usize, Error> {
        let len = self.u32()?;
        if len > limit {
            return Err(Fault::Capacity.into());
        }
        if len > self.0.remaining() {
            return Err(Fault::Truncated.into());
        }
        Ok(len)
    }

    fn owned(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut value = bytes(len)?;
        self.read(&mut value)?;
        Ok(value)
    }

    fn agrees(&mut self, expected: &[u8], scratch: &mut [u8]) -> Result<bool, Error> {
        let len = self.blob_len(scratch.len())?;
        if len != expected.len() {
            return Ok(false);
        }
        self.read(&mut scratch[..len])?;
        Ok(equal(&scratch[..len], expected))
    }

    fn payload(&mut self, limit: usize, budget: &mut usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let len = self.blob_len(limit.min(*budget))?;
        if len == 0 {
            return Err(Fault::Malformed.into());
        }
        *budget -= len;
        self.owned(len)
    }
}

fn code(row: &Option<Grant>) -> Option<&[u8]> {
    Some(row.as_ref()?.issued()?.code.as_slice())
}

fn token(row: &Option<Arc<Access>>) -> Option<&[u8]> {
    Some(row.as_ref()?.token.as_slice())
}

fn validate_unique(state: &mut State) -> Result<(), Fault> {
    state
        .grants
        .sort_unstable_by(|a, b| match (code(a), code(b)) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        });
    state
        .accesses
        .sort_unstable_by(|a, b| token(a).cmp(&token(b)));
    if duplicates(state.grants.iter().filter_map(code))
        || duplicates(state.accesses.iter().filter_map(token))
    {
        return Err(Fault::Conflict);
    }
    Ok(())
}

fn duplicates<'a>(rows: impl Iterator<Item = &'a [u8]>) -> bool {
    let mut previous = None;
    for bytes in rows {
        if previous.is_some_and(|last| equal(last, bytes)) {
            return true;
        }
        previous = Some(bytes);
    }
    false
}

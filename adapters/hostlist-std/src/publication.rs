//! Immutable publication bodies charged through their final HTTP reference.
use crate::{Core, Error, Fault};
use bytes::Bytes;
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use zeroize::Zeroizing;

const JSON_PREFIX: &[u8] = b"{\"hellos\":[";
const JSON_SUFFIX: &[u8] = b"]}";
const EMPTY_JSON_LEN: usize = JSON_PREFIX.len() + JSON_SUFFIX.len();

/// Current/publication and retained historical response memory bounds.
#[derive(Clone, Copy, Debug)]
pub struct PublicationLimits {
    /// Maximum binary publication body, official default 500000.
    pub binary_bytes: usize,
    /// Maximum JSON publication body including escaping.
    pub json_bytes: usize,
    /// Aggregate charged body capacity across current and in-flight revisions.
    pub retained_bytes: usize,
    /// Maximum cache rows visited in one bounded publication pass.
    pub entries: usize,
}
impl Default for PublicationLimits {
    fn default() -> Self {
        Self {
            binary_bytes: gnunet_hostlist::BODY_BYTES,
            json_bytes: 2_000_000,
            retained_bytes: 12_000_000,
            entries: 4096,
        }
    }
}
struct Budget {
    used: AtomicUsize,
    maximum: usize,
}

impl Budget {
    fn add(&self, bytes: usize) -> Result<(), Error> {
        self.used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(bytes).filter(|n| *n <= self.maximum)
            })
            .map(|_| ())
            .map_err(|_| Fault::Capacity.into())
    }
}

struct Charge {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Charge {
    fn reserve(budget: &Arc<Budget>, bytes: usize) -> Result<Self, Error> {
        budget.add(bytes)?;
        Ok(Self {
            budget: budget.clone(),
            bytes,
        })
    }

    fn ensure(&mut self, bytes: usize) -> Result<(), Error> {
        if bytes > self.bytes {
            self.budget.add(bytes - self.bytes)?;
            self.bytes = bytes;
        }
        Ok(())
    }

    fn retain(&mut self, data: Zeroizing<Vec<u8>>) -> Result<Bytes, Error> {
        // Transfer the already reserved capacity to the individual body.
        let bytes = data.capacity();
        self.bytes = self.bytes.checked_sub(bytes).ok_or(Fault::Capacity)?;
        Ok(Bytes::from_owner(BodyOwner {
            data,
            _charge: Self {
                budget: self.budget.clone(),
                bytes,
            },
        }))
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        if self.bytes != 0 {
            self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
        }
    }
}
struct BodyOwner {
    data: Zeroizing<Vec<u8>>,
    _charge: Charge,
}
impl AsRef<[u8]> for BodyOwner {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}
struct Published {
    revision: u64,
    observed: u64,
    expires: u64,
    binary: Bytes,
    json: Bytes,
}

impl Published {
    fn active_at(&self, now: u64) -> bool {
        self.observed <= now && now < self.expires
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Representation {
    Binary,
    Json,
}

pub(crate) struct PublishedBody {
    pub revision: u64,
    pub observed: u64,
    pub expires: u64,
    pub bytes: Bytes,
}

#[derive(Clone, Default)]
pub(crate) struct View(Rc<RefCell<Option<Published>>>);

impl View {
    pub(crate) fn revision(&self) -> Option<u64> {
        self.0.borrow().as_ref().map(|p| p.revision)
    }

    pub(crate) fn select(&self, representation: Representation, now: u64) -> Option<PublishedBody> {
        let slot = self.0.borrow();
        let publication = slot.as_ref()?;
        if !publication.active_at(now) {
            return None;
        }
        let bytes = match representation {
            Representation::Binary => &publication.binary,
            Representation::Json => &publication.json,
        };
        Some(PublishedBody {
            revision: publication.revision,
            observed: publication.observed,
            expires: publication.expires,
            bytes: bytes.clone(),
        })
    }
}

pub(crate) struct Publisher {
    view: View,
    budget: Arc<Budget>,
    limits: PublicationLimits,
}
fn escaped(input: &[u8]) -> Result<usize, Error> {
    input.iter().try_fold(2usize, |n, b| {
        n.checked_add(match b {
            b'"' | b'\\' => 2,
            0..=31 => 6,
            _ => 1,
        })
        .ok_or_else(|| Fault::Overflow.into())
    })
}
fn string(input: &[u8], output: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    output.push(b'"');
    for b in input {
        match b {
            b'"' => output.extend_from_slice(b"\\\""),
            b'\\' => output.extend_from_slice(b"\\\\"),
            0..=31 => {
                output.extend_from_slice(b"\\u00");
                output.push(HEX[usize::from(*b >> 4)]);
                output.push(HEX[usize::from(*b & 15)]);
            }
            _ => output.push(*b),
        }
    }
    output.push(b'"');
}
impl Publisher {
    pub fn new(limits: PublicationLimits) -> Result<Self, Error> {
        if limits.binary_bytes == 0
            || limits.binary_bytes > gnunet_hostlist::BODY_BYTES
            || limits.json_bytes < EMPTY_JSON_LEN
            || limits.retained_bytes < limits.binary_bytes.max(EMPTY_JSON_LEN)
            || limits.entries == 0
        {
            return Err(Fault::InvalidInput.into());
        }
        Ok(Self {
            view: View::default(),
            budget: Arc::new(Budget {
                used: AtomicUsize::new(0),
                maximum: limits.retained_bytes,
            }),
            limits,
        })
    }
    pub fn view(&self) -> View {
        self.view.clone()
    }
    pub fn clear(&self) {
        *self.view.0.borrow_mut() = None;
    }
    pub fn revision(&self) -> Option<u64> {
        self.view.revision()
    }
    pub fn binary_len(&self) -> usize {
        self.view.0.borrow().as_ref().map_or(0, |p| p.binary.len())
    }
    pub fn publish(&mut self, core: &Core, now: u64) -> Result<bool, Error> {
        if core.hello_count() > self.limits.entries {
            return Err(Fault::Capacity.into());
        }
        if self
            .view
            .0
            .borrow()
            .as_ref()
            .is_some_and(|p| p.revision == core.revision() && p.active_at(now))
        {
            return Ok(false);
        }
        let mut binary_len = 0usize;
        let mut json_len = EMPTY_JSON_LEN;
        let mut count = 0usize;
        let mut expires = u64::MAX;
        for frame in core.hellos(now) {
            if frame.bytes().len() > self.limits.binary_bytes.saturating_sub(binary_len) {
                continue;
            }
            let cost = escaped(frame.uri())?
                .checked_add(usize::from(count != 0))
                .ok_or(Fault::Overflow)?;
            if cost > self.limits.json_bytes.saturating_sub(json_len) {
                continue;
            }
            binary_len += frame.bytes().len();
            json_len += cost;
            count += 1;
            expires = expires.min(frame.expires());
        }
        let estimated = binary_len.checked_add(json_len).ok_or(Fault::Overflow)?;
        let mut charge = Charge::reserve(&self.budget, estimated)?;
        let mut binary = Zeroizing::new(Vec::new());
        binary
            .try_reserve_exact(binary_len)
            .map_err(|_| Fault::Capacity)?;
        let mut json = Zeroizing::new(Vec::new());
        json.try_reserve_exact(json_len)
            .map_err(|_| Fault::Capacity)?;
        let actual = binary
            .capacity()
            .checked_add(json.capacity())
            .ok_or(Fault::Overflow)?;
        charge.ensure(actual)?;
        json.extend_from_slice(JSON_PREFIX);
        let mut count = 0usize;
        for frame in core.hellos(now) {
            if frame.bytes().len() > self.limits.binary_bytes.saturating_sub(binary.len()) {
                continue;
            }
            let cost = escaped(frame.uri())?
                .checked_add(usize::from(count != 0))
                .ok_or(Fault::Overflow)?;
            if cost
                > self
                    .limits
                    .json_bytes
                    .saturating_sub(json.len() + JSON_SUFFIX.len())
            {
                continue;
            }
            binary.extend_from_slice(frame.bytes());
            if count != 0 {
                json.push(b',')
            }
            string(frame.uri(), &mut json);
            count += 1;
        }
        json.extend_from_slice(JSON_SUFFIX);
        let published = Published {
            revision: core.revision(),
            observed: now,
            expires,
            binary: charge.retain(binary)?,
            json: charge.retain(json)?,
        };
        *self.view.0.borrow_mut() = Some(published);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::{Core, Error, Fault, PublicationLimits, Publisher, Representation};
    use crate::{HelloFrame, Modes};
    use gnunet_hello::SignatureProfile;
    use std::sync::atomic::Ordering;

    const FRAME: &[u8] =
        include_bytes!("../../../crates/gnunet-hello/tests/fixtures/normal.message");
    const URI: &[u8] = include_bytes!("../../../crates/gnunet-hello/tests/fixtures/normal.url");

    fn hello(now: u64) -> Result<HelloFrame, Error> {
        let mut work = [0; 1024];
        Ok(HelloFrame::verify(
            FRAME,
            &mut work,
            gnunet_hello::Limits {
                maximum_input_bytes: FRAME.len(),
                maximum_address_bytes: 1024,
                maximum_addresses: 16,
            },
            SignatureProfile::Gnunet029,
            now,
        )?)
    }

    #[test]
    fn budgets_must_fit_an_empty_json_document() -> Result<(), Error> {
        let expected = b"{\"hellos\":[]}";
        let limits = PublicationLimits {
            binary_bytes: 1,
            json_bytes: expected.len(),
            retained_bytes: expected.len(),
            ..PublicationLimits::default()
        };
        for invalid in [
            PublicationLimits {
                json_bytes: limits.json_bytes - 1,
                ..limits
            },
            PublicationLimits {
                retained_bytes: limits.retained_bytes - 1,
                ..limits
            },
        ] {
            assert!(matches!(
                Publisher::new(invalid),
                Err(Error::Fault(Fault::InvalidInput))
            ));
        }
        let core = Core::new(Default::default(), Modes::default(), &[], 0)?;
        let mut publisher = Publisher::new(limits)?;
        assert!(publisher.publish(&core, 0)?);
        let body = publisher
            .view()
            .select(Representation::Json, 0)
            .ok_or(Fault::NotReady)?;
        assert_eq!(body.bytes.as_ref(), expected);
        Ok(())
    }

    #[test]
    fn a_slow_response_only_keeps_its_own_body_charge() -> Result<(), Error> {
        let mut core = Core::new(Default::default(), Modes::default(), &[], 0)?;
        let first = hello(0)?;
        let peer = first.peer();
        assert!(core.accept(first, 0)?);

        // Infer the actual allocator capacities from a probe with no retained
        // HTTP views. The test budget must admit all except both old bodies.
        let mut probe = Publisher::new(PublicationLimits::default())?;
        assert!(probe.publish(&core, 0)?);
        let full_charge = probe.budget.used.load(Ordering::Relaxed);
        assert!(core.remove(peer)?);
        assert!(probe.publish(&core, 1)?);
        let empty_charge = probe.budget.used.load(Ordering::Relaxed);
        drop(probe);

        let mut publisher = Publisher::new(PublicationLimits {
            binary_bytes: FRAME.len(),
            retained_bytes: 2 * full_charge + empty_charge - 1,
            ..PublicationLimits::default()
        })?;
        let view = publisher.view();
        assert!(core.accept(hello(2)?, 2)?);
        assert!(publisher.publish(&core, 2)?);
        let binary = view.select(Representation::Binary, 2).ok_or(Fault::Stale)?;
        let json = view.select(Representation::Json, 2).ok_or(Fault::Stale)?;
        assert_eq!(binary.bytes.as_ref(), FRAME);
        assert_eq!(
            json.bytes.as_ref(),
            [b"{\"hellos\":[\"".as_slice(), URI, b"\"]}"].concat()
        );

        assert!(core.remove(peer)?);
        assert!(publisher.publish(&core, 3)?);
        let empty_revision = core.revision();
        assert!(core.accept(hello(4)?, 4)?);
        assert!(matches!(
            publisher.publish(&core, 4),
            Err(Error::Fault(Fault::Capacity))
        ));
        assert_eq!(publisher.revision(), Some(empty_revision));

        // The JSON response has finished while the original binary is still
        // held by its client. A refresh can now coexist with that binary.
        drop(json);
        assert!(publisher.publish(&core, 4)?);
        assert_eq!(binary.bytes.as_ref(), FRAME);
        let latest = view.select(Representation::Binary, 4).ok_or(Fault::Stale)?;
        assert_eq!(latest.revision, core.revision());
        assert_eq!(latest.bytes.as_ref(), FRAME);
        Ok(())
    }
}

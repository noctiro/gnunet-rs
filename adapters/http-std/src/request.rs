use crate::{Error, Fault, limits::MAX_SOAP_BODY_BYTES, transport::copy};
use bytes::Bytes;
use std::{cell::Cell, fmt, rc::Rc};
use zeroize::Zeroizing;

mod uri;
pub(crate) use uri::resolve_redirect;
pub use uri::validate_uri;

/// Caller-owned allocation domain. Slots may reuse it without reviving an old job.
pub struct Instance {
    domain: Rc<()>,
    next: Cell<u64>,
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
impl Instance {
    /// New independent domain with checked serial allocation and no global state.
    pub fn new() -> Self {
        Self {
            domain: Rc::new(()),
            next: Cell::new(1),
        }
    }
    fn allocate(&self) -> Result<Job, Error> {
        let serial = self.next.get();
        let next = serial.checked_add(1).ok_or(Fault::Overflow)?;
        self.next.set(next);
        Ok(Job {
            domain: self.domain.clone(),
            serial,
        })
    }
}
/// Original request identity, never reconstructed from a URL or replacement IO.
#[derive(Clone)]
pub struct Job {
    domain: Rc<()>,
    serial: u64,
}
impl PartialEq for Job {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain) && self.serial == other.serial
    }
}
impl Eq for Job {}
impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HttpJob")
            .field(&Rc::as_ptr(&self.domain))
            .field(&self.serial)
            .finish()
    }
}
/// Only operations used by this library's concrete consumers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Method {
    /// Safe GET with a bounded response body.
    Get,
    /// HEAD, with no entity body consumed regardless of Content-Length.
    Head,
    /// Bounded SOAP POST. Never automatically redirected or replayed.
    SoapPost,
}
impl Method {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::SoapPost => "POST",
        }
    }
}
/// Explicit redirect policy for GET or HEAD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Redirects {
    /// Return the original actual response, including redirect status/body.
    None,
    /// GET/HEAD only: at most the configured transport cap, no HTTPS downgrade.
    Follow,
}
struct Body(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
enum Operation {
    Get(Redirects),
    Head(Redirects),
    Soap {
        action: Zeroizing<Vec<u8>>,
        body: Bytes,
    },
}

struct Data {
    job: Job,
    uri: Zeroizing<Vec<u8>>,
    until: u64,
    operation: Operation,
    admitted: Cell<bool>,
}
/// Immutable bounded original request. Clone shares exactly one zeroizing body,
/// URI and allocation identity; it does not replay or renew the original request.
#[derive(Clone)]
pub struct Request(Rc<Data>);
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("job", &self.0.job)
            .field("method", &self.method())
            .field("until", &self.0.until)
            .field("uri", &"[redacted]")
            .field("body_bytes", &self.body_len())
            .finish()
    }
}
impl Request {
    fn build(
        instance: &Instance,
        uri: &[u8],
        until: u64,
        operation: impl FnOnce() -> Result<Operation, Error>,
    ) -> Result<Self, Error> {
        if until == u64::MAX {
            return Err(Fault::InvalidInput.into());
        }
        validate_uri(uri)?;
        let operation = operation()?;
        let uri = copy(uri)?;
        let job = instance.allocate()?;
        Ok(Self(Rc::new(Data {
            job,
            uri,
            until,
            operation,
            admitted: Cell::new(false),
        })))
    }
    /// New actual GET intent. A later Client owns its single transport admission.
    pub fn get(
        instance: &Instance,
        uri: &[u8],
        until: u64,
        redirects: Redirects,
    ) -> Result<Self, Error> {
        Self::build(instance, uri, until, || Ok(Operation::Get(redirects)))
    }
    /// New actual HEAD intent, with the same explicit safe redirect policy.
    pub fn head(
        instance: &Instance,
        uri: &[u8],
        until: u64,
        redirects: Redirects,
    ) -> Result<Self, Error> {
        Self::build(instance, uri, until, || Ok(Operation::Head(redirects)))
    }
    /// New SOAP POST intent. The exact original action/body are copied once into
    /// zeroizing owners. Even a 307/308 response cannot authorize automatic replay.
    pub fn soap(
        instance: &Instance,
        uri: &[u8],
        until: u64,
        action: &[u8],
        body: &[u8],
    ) -> Result<Self, Error> {
        Self::build(instance, uri, until, || {
            const MAX_ACTION_BYTES: usize = 256;
            if action.is_empty()
                || action.len() > MAX_ACTION_BYTES
                || !action
                    .iter()
                    .all(|b| b.is_ascii_graphic() && *b != b'"' && *b != b'\\')
                || body.len() > MAX_SOAP_BODY_BYTES
            {
                return Err(Fault::InvalidInput.into());
            }
            Ok(Operation::Soap {
                action: copy(action)?,
                body: Bytes::from_owner(Body(copy(body)?)),
            })
        })
    }
    /// Original allocation identity.
    pub fn job(&self) -> &Job {
        &self.0.job
    }
    /// Explicit raw configured URL; never implicitly printed or persisted.
    pub fn uri(&self) -> &[u8] {
        &self.0.uri
    }
    /// Original absolute logical target, not a relative TTL.
    pub fn until(&self) -> u64 {
        self.0.until
    }
    /// Actual immutable method.
    pub fn method(&self) -> Method {
        match self.0.operation {
            Operation::Get(_) => Method::Get,
            Operation::Head(_) => Method::Head,
            Operation::Soap { .. } => Method::SoapPost,
        }
    }
    /// Explicit safe-method redirect policy.
    pub fn redirects(&self) -> Redirects {
        match self.0.operation {
            Operation::Get(redirects) | Operation::Head(redirects) => redirects,
            Operation::Soap { .. } => Redirects::None,
        }
    }
    pub(crate) fn soap_parts(&self) -> Option<(&[u8], &Bytes)> {
        match &self.0.operation {
            Operation::Soap { action, body } => Some((action, body)),
            Operation::Get(_) | Operation::Head(_) => None,
        }
    }
    pub(crate) fn body_len(&self) -> usize {
        self.soap_parts().map_or(0, |(_, body)| body.len())
    }
    pub(crate) fn claim(&self) -> Result<(), Error> {
        if self.0.admitted.replace(true) {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(())
    }
}

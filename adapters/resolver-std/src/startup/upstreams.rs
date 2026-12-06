use gnunet_types::Error;
use std::{
    future::pending,
    net::SocketAddr,
    sync::{Arc, LazyLock},
};
use tokio::sync::watch;

type Endpoints = Arc<[SocketAddr]>;

static EMPTY_ENDPOINTS: LazyLock<Endpoints> = LazyLock::new(Arc::default);

/// An ordered network snapshot of up to 32 numeric DNS endpoints.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Upstreams(Vec<SocketAddr>);

impl Upstreams {
    /// Maximum distinct endpoints in one snapshot.
    pub const MAX_ENDPOINTS: usize = 32;

    /// Preserve address family, numeric IPv6 scope and priority. Keep only the
    /// first occurrence of an exact endpoint. An empty list revokes DNS.
    pub fn new(endpoints: impl IntoIterator<Item = SocketAddr>) -> Result<Self, Error> {
        let mut ordered = Self::default();
        for address in endpoints {
            ordered.insert(address)?;
        }
        Ok(ordered)
    }

    /// Append a new endpoint at the lowest priority. A duplicate keeps its place.
    ///
    /// # Errors
    /// Returns an error for unspecified addresses, zero ports or exhausted capacity.
    pub fn insert(&mut self, address: SocketAddr) -> Result<(), Error> {
        if address.port() == 0 || address.ip().is_unspecified() {
            return Err(Error::InvalidInput);
        }
        if self.0.contains(&address) {
            return Ok(());
        }
        if self.0.len() >= Self::MAX_ENDPOINTS {
            return Err(Error::Capacity);
        }
        self.0.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.0.push(address);
        Ok(())
    }

    /// Configured endpoints in preferred attempt order.
    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.0
    }

    /// Transfer the validated endpoints in their preferred order.
    pub fn into_endpoints(self) -> Vec<SocketAddr> {
        self.0
    }
}

/// Thread-safe producer for the latest original DNS network snapshot.
#[derive(Clone)]
pub struct UpstreamUpdates(watch::Sender<Published>);

impl UpstreamUpdates {
    /// Publish the latest snapshot, even when it reuses the previous network's
    /// addresses. Success at this boundary is submission only.
    pub fn replace(&self, upstreams: Upstreams) {
        let _previous = self
            .0
            .send_replace(Published::Update(shared(upstreams.into_endpoints())));
    }
}

enum Published {
    Waiting,
    Startup(Endpoints),
    Update(Endpoints),
}

impl Published {
    fn update(&self) -> Option<Endpoints> {
        match self {
            Self::Update(endpoints) => Some(endpoints.clone()),
            Self::Waiting | Self::Startup(_) => None,
        }
    }
}

struct Publication {
    startup: Option<watch::Sender<Published>>,
    receive: watch::Receiver<Published>,
}

impl Publication {
    fn new() -> (watch::Sender<Published>, Self) {
        let (send, receive) = watch::channel(Published::Waiting);
        let startup = Some(send.clone());
        (send, Self { startup, receive })
    }
}

/// Receiver owned by the embedded Resolver. Default keeps its startup inputs.
#[derive(Default)]
pub struct UpstreamChanges(Option<Publication>);

/// Read-only DNSSTUB upstreams for another service on the same node.
/// The default always returns an empty list, for example with system DNS.
#[derive(Clone, Default)]
pub struct UpstreamSnapshot(Option<watch::Receiver<Published>>);

impl UpstreamSnapshot {
    /// Share the latest publication's allocation. An explicit empty update
    /// supersedes the original startup endpoints, even before readiness.
    #[must_use]
    pub fn snapshot(&self) -> Arc<[SocketAddr]> {
        if let Some(changes) = &self.0 {
            match &*changes.borrow() {
                Published::Startup(endpoints) | Published::Update(endpoints) => {
                    return endpoints.clone();
                }
                Published::Waiting => {}
            }
        }
        Arc::clone(&EMPTY_ENDPOINTS)
    }
}

impl UpstreamChanges {
    /// Obtain a reader before moving these inputs into the datagram service.
    /// Until startup registers its servers, the reader reports no endpoints
    /// unless a replacement has already been published.
    pub fn snapshot_reader(&mut self) -> UpstreamSnapshot {
        let publication = self.0.get_or_insert_with(|| Publication::new().1);
        UpstreamSnapshot(Some(publication.receive.clone()))
    }

    pub(super) fn publish_startup(
        &mut self,
        servers: impl ExactSizeIterator<Item = SocketAddr>,
    ) -> Result<(), Error> {
        let Some(publisher) = self.0.as_mut().and_then(|source| source.startup.take()) else {
            return Ok(());
        };
        // The service already owns the registrations. Only another receiver
        // needs a copy, and any earlier update would replace it.
        if publisher.receiver_count() <= 1 || !matches!(*publisher.borrow(), Published::Waiting) {
            return Ok(());
        }
        let mut endpoints = Vec::new();
        endpoints
            .try_reserve_exact(servers.len())
            .map_err(|_| Error::Capacity)?;
        endpoints.extend(servers);
        let startup = shared(endpoints);
        let _published = publisher.send_if_modified(move |current| {
            if matches!(current, Published::Waiting) {
                *current = Published::Startup(startup);
                true
            } else {
                false
            }
        });
        Ok(())
    }

    pub(super) fn take_pending(&mut self) -> Option<Endpoints> {
        self.0.as_mut()?.receive.borrow_and_update().update()
    }

    pub(super) async fn next(&mut self) -> Endpoints {
        while let Some(source) = &mut self.0 {
            let receiver = &mut source.receive;
            if receiver.changed().await.is_err() {
                self.0 = None;
            } else if let Some(snapshot) = receiver.borrow_and_update().update() {
                return snapshot;
            }
        }
        pending().await
    }
}

/// Create an initially unfixed, coalescing port for one embedded Resolver.
pub fn upstream_updates() -> (UpstreamUpdates, UpstreamChanges) {
    let (send, publication) = Publication::new();
    (UpstreamUpdates(send), UpstreamChanges(Some(publication)))
}

fn shared(endpoints: Vec<SocketAddr>) -> Endpoints {
    if endpoints.is_empty() {
        Arc::clone(&EMPTY_ENDPOINTS)
    } else {
        Arc::from(endpoints)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    #[test]
    fn startup_keeps_registration_order_and_update_revokes_even_before_startup() -> Result<(), Error>
    {
        let first = SocketAddr::from((Ipv4Addr::LOCALHOST, 5300));
        let scoped = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 5353, 0, 7).into();
        let startup = [first, scoped, first];
        let mut fixed = UpstreamChanges::default();
        let reader = fixed.snapshot_reader();
        assert!(reader.snapshot().is_empty());
        fixed.publish_startup(startup.into_iter())?;
        assert_eq!(&*reader.snapshot(), &startup);
        assert!(fixed.take_pending().is_none());

        let (updates, mut changes) = upstream_updates();
        let reader = changes.snapshot_reader();
        updates.replace(Upstreams::default());
        changes.publish_startup(startup.into_iter())?;
        let revoked = changes.take_pending().ok_or(Error::Stale)?;
        assert!(revoked.is_empty());
        assert!(Arc::ptr_eq(&revoked, &reader.snapshot()));

        updates.replace(Upstreams::new([scoped, first, scoped])?);
        let latest = changes.take_pending().ok_or(Error::Stale)?;
        assert_eq!(&*latest, &[scoped, first]);
        assert!(Arc::ptr_eq(&latest, &reader.snapshot()));
        updates.replace(Upstreams::default());
        assert!(reader.snapshot().is_empty());
        assert_eq!(&*latest, &[scoped, first]);
        assert!(UpstreamSnapshot::default().snapshot().is_empty());
        Ok(())
    }
}

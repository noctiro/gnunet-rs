//! Count live rows by their original local listener and native peer route.
use super::index::{Binding, Index};
use crate::endpoint::ConnectionRoute;
use gnunet_types::Error;
use std::num::NonZeroU32;

pub(super) struct Routes(Index<ConnectionRoute, NonZeroU32>);

impl Routes {
    pub(super) fn new() -> Self {
        Self(Index::new())
    }

    pub(super) fn contains(&self, route: ConnectionRoute) -> bool {
        self.0.get(route).is_some()
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        self.0.reserve()
    }

    pub(super) fn prepare(&mut self, route: ConnectionRoute) -> Result<Claim<'_>, Error> {
        let binding = self.0.reserved_binding(route)?;
        let total = match &binding {
            Binding::Occupied(count) => count.checked_add(1).ok_or(Error::Overflow)?,
            Binding::Vacant(_) => NonZeroU32::MIN,
        };
        Ok(Claim { binding, total })
    }

    pub(super) fn retire(&mut self, route: ConnectionRoute) {
        match self.0.reserved_binding(route) {
            Ok(Binding::Occupied(count)) => {
                if let Some(remaining) = NonZeroU32::new(count.get() - 1) {
                    *count = remaining;
                } else {
                    let removed = self.0.take(route);
                    debug_assert_eq!(removed, Some(NonZeroU32::MIN));
                }
            }
            _ => debug_assert!(false, "live row has no route binding"),
        }
    }

    pub(super) fn reclaim(&mut self) {
        self.0.reclaim();
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

/// The count is committed only once the row owns its queue and wake slot.
pub(super) struct Claim<'a> {
    binding: Binding<'a, ConnectionRoute, NonZeroU32>,
    total: NonZeroU32,
}

impl Claim<'_> {
    pub(super) fn commit(self) {
        match self.binding {
            Binding::Occupied(current) => *current = self.total,
            Binding::Vacant(binding) => binding.insert(self.total),
        }
    }
}

#[cfg(all(test, feature = "fresh-tls"))]
mod tests {
    use super::*;
    use crate::route::Listener;

    #[test]
    fn live_cids_share_only_their_original_listener_route() -> Result<(), Box<dyn std::error::Error>>
    {
        let first_listener = Listener::test_route("127.0.0.1:2086".parse()?);
        let second_listener = Listener::test_route("127.0.0.1:2087".parse()?);
        let remote = "127.0.0.1:12345".parse()?;
        let a = ConnectionRoute::test_route(0, first_listener, remote)?;
        let b = ConnectionRoute::test_route(1, second_listener, remote)?;
        assert_eq!(a.address(), b.address());
        assert_eq!(a.label(), b.label());

        let mut routes = Routes::new();
        routes.reserve()?;
        {
            let _aborted = routes.prepare(a)?;
        }
        assert!(!routes.contains(a));
        routes.prepare(a)?.commit();
        assert!(!routes.contains(b));
        routes.prepare(a)?.commit();
        routes.reserve()?;
        routes.prepare(b)?.commit();
        routes.retire(a);
        assert!(routes.contains(a));
        routes.retire(a);
        assert!(!routes.contains(a));
        assert!(routes.contains(b));
        routes.clear();
        assert!(!routes.contains(b));
        Ok(())
    }
}

//! Standalone Engine admission for the shared independent DV PILS bootstrap.
use crate::{Failure, owner::Owner, sender::DvScope, settings::Settings};
use gnunet_client_host::EndpointSource;
use gnunet_pils::client::Instance;
use gnunet_transport_dv_bridge_host::session::bootstrap::{self, Policy};
use gnunet_types::{Entropy, Error};
use std::{
    sync::Arc,
    task::{Context, Poll},
};

/// Ready independent DV client and its exact standalone Engine scope.
pub type Ready<'pils, 'owner> = bootstrap::Ready<'pils, DvScope<'owner>>;

/// The original native DV PILS client before standalone Engine attachment.
#[must_use = "poll or close the original source; dropping it cannot yield Ready"]
pub struct Bootstrap<'pils>(bootstrap::Bootstrap<'pils>);

impl<'pils> Bootstrap<'pils> {
    /// Construct the original client under the configured finite budgets.
    pub fn new(
        instance: &'pils mut Instance,
        endpoint: EndpointSource,
        settings: &Settings,
    ) -> Result<Self, Failure> {
        Ok(Self(bootstrap::Bootstrap::new(
            instance,
            endpoint,
            Policy {
                profile: settings.profile,
                client: settings.pils.client,
                hello: settings.publication.hello,
                source: settings.pils.source,
                initial: settings.pils.initial,
                input: settings.pils.input,
            },
        )?))
    }

    /// Poll one client step and attach only to the exact current standalone Engine.
    pub fn poll<'owner, E: Entropy>(
        &mut self,
        cx: &mut Context<'_>,
        owner: &Owner<'owner, E>,
    ) -> Poll<Result<Ready<'pils, 'owner>, Failure>> {
        self.0.poll(cx, |identity, clock, now| {
            let (Some(scope), Some(current)) = (owner.dv_scope(), owner.dv_identity()) else {
                return Ok(None);
            };
            if !Arc::ptr_eq(clock, &owner.dv_clock()) {
                return Err(Error::InvalidInput.into());
            }
            if identity.peer() != current.peer() {
                return Ok(None);
            }
            if now >= current.expiration().as_micros() {
                return Err(Error::Deadline.into());
            }
            Ok(owner.dv_source_attach_ready(&scope)?.then_some(scope))
        })
    }

    /// Physically close the original native client.
    pub fn close(&mut self) {
        self.0.close();
    }
}

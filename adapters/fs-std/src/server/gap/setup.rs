//! Fresh GAP protocol state and native source composition.

use super::{
    Error, Local, MESSAGE_TYPES, Packet, PeerRecord, Report, RespectInstance, Router, respect,
    respect_store, retries, source, storage,
};
use gnunet_core_client_host::{self as core, Client};
use gnunet_fs::gap as pure;
use gnunet_resources::validate_array_capacity;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::core::ClassOrder;
use std::{collections::VecDeque, sync::Arc, time::Duration};

/// Original CORE endpoint and the bounds of its application client.
pub struct CoreSetup<'id> {
    /// Exclusive CORE application-client brand.
    pub instance: &'id mut core::Instance,
    /// Native endpoint with its original clock.
    pub endpoint: core::EndpointSource,
    /// Wire class byte order selected for this CORE client.
    pub order: ClassOrder,
    /// Bounds on native frame storage and outstanding operations.
    pub limits: core::Limits,
}

/// Caller backing for the portable GAP routes, peers and outgoing frame.
pub struct RoutingSlots<'id, 'slots, 'bytes> {
    /// Exclusive routing-token brand.
    pub instance: &'id mut pure::Instance,
    /// Original peer slots.
    pub neighbors: &'slots mut [pure::NeighborSlot],
    /// Query and result slots.
    pub routes: &'slots mut [pure::RouteSlot<'bytes>],
    /// Local and reverse path slots.
    pub paths: &'slots mut [pure::PathSlot],
    /// Scratch for one outgoing frame.
    pub output: &'slots mut [u8],
    /// Portable forwarding and retention bounds.
    pub limits: pure::Limits,
}

/// Caller backing for GAP release policy and cover accounting.
pub struct PrivacySlots<'id, 'slots> {
    /// Exclusive release-permission brand.
    pub instance: &'id mut pure::privacy::Instance,
    /// Cover-credit rows.
    pub credits: &'slots mut [pure::privacy::CreditSlot<'id>],
    /// Original release-intent rows.
    pub intents: &'slots mut [pure::privacy::IntentSlot<'id>],
    /// Release and cover-window policy.
    pub limits: pure::privacy::Limits,
}

/// Fresh routing and privacy owners that have never issued work.
pub struct ProtocolState<'id, 'slots, 'bytes> {
    gap: pure::Router<'id, 'slots, 'bytes>,
    privacy: pure::privacy::Policy<'id, 'slots>,
}

impl<'id, 'slots, 'bytes> ProtocolState<'id, 'slots, 'bytes> {
    /// Validate the caller's slots and construct one fresh protocol state.
    ///
    /// # Errors
    ///
    /// Rejects insufficient backing, invalid limits or retained live rows.
    pub fn new(
        routing: RoutingSlots<'id, 'slots, 'bytes>,
        privacy: PrivacySlots<'id, 'slots>,
    ) -> Result<Self, ProtocolError> {
        let gap = pure::Router::new(
            routing.instance,
            routing.neighbors,
            routing.routes,
            routing.paths,
            routing.output,
            routing.limits,
        )?;
        let privacy = pure::privacy::Policy::new(
            privacy.instance,
            privacy.credits,
            privacy.intents,
            privacy.limits,
        )?;
        Ok(Self { gap, privacy })
    }
}

/// Respect accounting selected before this router may admit any CORE traffic.
pub enum Accounting<'id> {
    /// Use the original PEERSTORE configuration and canonical CORE clock.
    Peerstore {
        /// Dedicated native PEERSTORE client instance for this router.
        instance: &'id mut RespectInstance,
        /// Original PEERSTORE endpoint with the same clock as the CORE endpoint.
        endpoint: core::EndpointSource,
    },
    /// Run a caller-controlled topology without a PEERSTORE dependency.
    Unmetered,
}

/// Explicit finite host scheduling/source/native bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bounded local FS consumer owners, including their pending Ended notices.
    pub local_routes: usize,
    /// Actual current/waiting/retiring CORE generations; at least P+native.sends.
    pub peer_records: usize,
    /// Complete owned incoming CORE packets awaiting one-inner-frame processing.
    pub packets: usize,
    /// Original local query wait, using the same source clock as CORE.
    pub query_timeout: Duration,
    /// Finite original send wait; a timed-out partial frame physically retires
    /// its whole original MQ and reports uncertainty instead of replaying it.
    pub send_timeout: Duration,
    /// Actual local offered GAP priority; no remote metadata is inferred.
    pub priority: u32,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            local_routes: 128,
            peer_records: 96,
            packets: 4,
            query_timeout: Duration::from_secs(30),
            send_timeout: Duration::from_secs(10),
            priority: 32,
        }
    }
}
impl<
    'c,
    'g,
    'slots,
    'bytes,
    S: source::BlockSource,
    E: pure::Entropy,
    const P: usize,
    const N: usize,
> Router<'c, 'g, 'slots, 'bytes, S, E, P, N>
{
    /// Construct the CORE application client with the FS subscriptions.
    /// Optional storage and respect accounting must share its clock. The
    /// source factory is called only after setup checks pass.
    ///
    /// # Errors
    ///
    /// Rejects incompatible source clocks, invalid limits or a failure to
    /// prepare an original native source.
    pub fn new(
        core: CoreSetup<'c>,
        protocol: ProtocolState<'g, 'slots, 'bytes>,
        accounting: Accounting<'c>,
        storage: Option<storage::Setup<'g, 'slots, 'bytes>>,
        source_factory: impl FnOnce(Arc<dyn RuntimeClock>) -> Result<S, source::Failure>,
        entropy: E,
        limits: Limits,
    ) -> Result<Self, Error> {
        let CoreSetup {
            instance,
            endpoint,
            order,
            limits: native_limits,
        } = core;
        let ProtocolState { gap, privacy } = protocol;
        if limits.local_routes == 0
            || limits.packets == 0
            || limits.peer_records
                < P.checked_add(native_limits.sends)
                    .ok_or(ProtocolError::Capacity)?
            || limits.query_timeout.is_zero()
            || limits.send_timeout.is_zero()
        {
            return Err(ProtocolError::InvalidInput.into());
        }
        validate_array_capacity::<PeerRecord<'c, 'g>>(limits.peer_records)?;
        validate_array_capacity::<Packet<'c>>(limits.packets)?;
        validate_array_capacity::<Local<'g>>(limits.local_routes)?;
        let clock = endpoint.clock();
        if matches!(&accounting, Accounting::Peerstore { endpoint, .. } if !Arc::ptr_eq(&clock, &endpoint.clock()))
        {
            return Err(ProtocolError::Conflict.into());
        }
        let storage = storage
            .map(|setup| storage::Driver::new(setup, &clock))
            .transpose()?;
        let retries = match &accounting {
            Accounting::Peerstore { .. } => Some(retries::Queue::new(gap.retry_capacity()?)?),
            Accounting::Unmetered => None,
        };
        let native = Client::new(instance, endpoint, order, 0, &MESSAGE_TYPES, native_limits)?;
        let respect = match accounting {
            Accounting::Peerstore { instance, endpoint } => {
                let store = respect_store::Store::new(
                    instance,
                    endpoint,
                    respect_store::Limits {
                        operations: 1,
                        ..Default::default()
                    },
                )
                .map_err(|error| Error::Respect(Box::new(error)))?;
                Some(
                    respect::Book::new(store, limits.peer_records)
                        .map_err(|error| Error::Respect(Box::new(error)))?,
                )
            }
            Accounting::Unmetered => None,
        };
        // Construction cannot leave the configured provider partly available.
        // Retain the factory's original scope inside a distinct lifecycle fault;
        // ordinary source observations below do not receive this promotion.
        let source = source_factory(clock.clone()).map_err(Error::SourceInitialization)?;
        Ok(Self {
            native,
            gap,
            privacy,
            privacy_timer: None,
            storage,
            storage_timer: None,
            storage_retirement_error: None,
            respect,
            datastore_load: pure::load::DatastoreLoad::new(),
            control: None,
            control_turn: true,
            source,
            entropy,
            clock,
            peers: Vec::new(),
            packets: VecDeque::new(),
            locals: Vec::new(),
            initial_cursor: 0,
            retries,
            job: None,
            source_item: None,
            source_paused: false,
            source_sweep_failed: false,
            source_terminal_observed: false,
            send: None,
            epoch: None,
            limits,
            last_route: 0,
            round: 0,
            route_cursor: 0,
            return_cursor: 0,
            peer_cursor: 0,
            stopping: false,
            closed: false,
            last_now: 0,
            maintenance: None,
            report: Report::default(),
        })
    }
}

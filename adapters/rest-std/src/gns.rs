//! Actual GNS native queries; no GNS service/resolver/recovery backend is created.
use crate::{Context, Error, OwnedRequest, Response, output::Json};
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_gns_api_host::lookup::route::{Failure as RouteFailure, Route};
use gnunet_gns_client_host::{
    BoundedClient, Instance, LocalOptions, MAX_NAME_BYTES, Parameters, Progress,
};
use gnunet_gnsrecord::RecordType;
#[cfg(feature = "oidc")]
use gnunet_gnsrecord::ZoneKey;
use gnunet_identity_client_host::{Lookup, LookupOutcome, LookupProgress};
use gnunet_types::Error as Fault;
use std::future::poll_fn;
use tokio::time::Instant;
/// Explicit existing GNS query endpoint/configuration, with independent native
/// capacity. Construction opens no socket and owns no hidden Resolver.
pub struct Gns {
    source: EndpointSource,
    configuration: LiveConfiguration,
    limits: gnunet_gns_client_host::Limits,
}
pub(crate) struct Frozen {
    source: EndpointSource,
    configuration: gnunet_config::Configuration,
    limits: gnunet_gns_client_host::Limits,
}
impl Gns {
    /// Retain only caller-supplied native query authority and original mapping cfg.
    pub fn new(
        source: EndpointSource,
        configuration: LiveConfiguration,
        limits: gnunet_gns_client_host::Limits,
    ) -> Self {
        Self {
            source,
            configuration,
            limits,
        }
    }
    pub(crate) fn freeze_with(
        &self,
        sources: &crate::Sources,
    ) -> Result<(crate::Sources, Frozen), Error> {
        let [identity, namestore, reclaim, source] = EndpointSource::snapshot_all([
            &sources.identity,
            &sources.namestore,
            &sources.reclaim,
            &self.source,
        ])?;
        let configuration = match source.configuration_snapshot()? {
            Some(cfg) => cfg,
            None => self.configuration.snapshot()?,
        };
        Ok((
            crate::Sources {
                identity,
                namestore,
                reclaim,
            },
            Frozen {
                source,
                configuration,
                limits: self.limits,
            },
        ))
    }
    /// Exact source clock, for Context attachment domain checks.
    pub fn clock(&self) -> std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock> {
        self.source.clock()
    }
}
impl<I: gnunet_dns::Idna> Context<'_, I> {
    pub(crate) async fn gns(
        &self,
        request: OwnedRequest,
        port: &Frozen,
        until: u64,
        hard: Instant,
    ) -> Result<Response, Error> {
        if request.suffix.is_empty() {
            return Err(Error::GnsNotFound);
        }
        let name = request.suffix.as_slice();
        let kind = request
            .query(b"record_type", self.limits.bytes)?
            .and_then(|t| {
                std::str::from_utf8(&t)
                    .ok()
                    .and_then(gnunet_gnsrecord_text::typename_to_number)
            })
            .unwrap_or(RecordType::ANY);
        let selected = Route::select(&port.configuration, name, LocalOptions::DEFAULT, Some(hard))
            .map_err(|failure| match failure {
                RouteFailure::Configuration(error) | RouteFailure::Protocol(error) => error.into(),
                RouteFailure::Deadline => Error::Deadline,
            })?;
        if Instant::now() >= hard {
            return Err(Error::Deadline);
        }
        let route = if let Some(selected) = selected {
            selected
        } else {
            // This is the actual official IDENTITY suffix lookup, not a fabricated
            // default zone and not a replay of an old monitor or lost provider source.
            let mut lookup = Lookup::by_suffix(
                self.instances.identity,
                self.sources.identity.duplicate()?,
                name,
                until,
                self.limits.identity,
            )?;
            let identity = loop {
                match poll_fn(|cx| lookup.poll(cx, Some(hard))).await? {
                    LookupProgress::Finished {
                        outcome: LookupOutcome::Found(identity),
                        ..
                    } => break identity,
                    LookupProgress::Finished {
                        outcome: LookupOutcome::ResultCode(200),
                        ..
                    } => return Err(Error::GnsNotFound),
                    LookupProgress::Finished {
                        outcome: LookupOutcome::ResultCode(code),
                        ..
                    } => return Err(Error::Service(code)),
                    LookupProgress::Finished {
                        outcome:
                            LookupOutcome::Local {
                                reason,
                                submission,
                                result_code,
                            },
                        ..
                    } => {
                        return Err(Error::IdentityRetired {
                            reason,
                            submission,
                            result_code,
                        });
                    }
                    LookupProgress::Source(gnunet_identity_client_host::Progress::Lost {
                        cause,
                        ..
                    }) => return Err(Error::IdentitySource(cause)),
                    LookupProgress::Source(gnunet_identity_client_host::Progress::Unavailable(
                        error,
                    )) => return Err(Error::Native(error)),
                    LookupProgress::Source(
                        gnunet_identity_client_host::Progress::ConnectRetry { error, .. },
                    ) => return Err(Error::Io(error)),
                    LookupProgress::Source(gnunet_identity_client_host::Progress::WaitDeadline) => {
                        return Err(Error::Deadline);
                    }
                    LookupProgress::Closed => return Err(Error::SourceLost),
                    _ => {}
                }
            };
            Route::from_ego(name, &identity)?
        };
        if Instant::now() >= hard {
            return Err(Error::Deadline);
        }
        let (zone, relative, options) = route.into_parts();
        // The instance and MQ stay inside this one consuming request future. None of
        // their tokens escapes or can be rebound to a later HTTP slot/source.
        let mut instance = Instance::new();
        let mut client = BoundedClient::<1, MAX_NAME_BYTES>::new(
            &mut instance,
            port.source.duplicate()?,
            port.limits,
        )?;
        let query = client.lookup(Parameters::new(zone, kind, options), relative)?;
        loop {
            match client.drive(Some(hard)).await? {
                Progress::Answer(answer) if answer.query() == query => {
                    let records = answer.records();
                    let mut json = Json::new(self.limits.output_bytes)?;
                    if records.is_empty() {
                        json.raw(b"{\"record_name\":")?;
                        json.string(name)?;
                        json.raw(b",\"data\":[]}")?;
                    } else if !self.record_json(&mut json, name, records.iter(), None)? {
                        return Err(Fault::Malformed.into());
                    }
                    let _physical_close = client.close();
                    return Ok(Response::json(json.bytes));
                }
                Progress::Lost { cause, .. } => {
                    let _physical_close = client.close();
                    return Err(Error::GnsSource(cause));
                }
                Progress::Refused { reason, .. } => return Err(reason.into()),
                Progress::ConnectRetry { error, .. } => return Err(Error::Io(error)),
                Progress::Unavailable(error) => return Err(Error::Native(error)),
                Progress::Capacity(_) => return Err(Fault::Capacity.into()),
                Progress::WaitDeadline => return Err(Error::Deadline),
                Progress::Closed => return Err(Error::SourceLost),
                _ => {}
            }
        }
    }
}
#[cfg(feature = "oidc")]
impl Frozen {
    /// Actual native direct-zone query for the official redirect record. The
    /// original endpoint was frozen before any IDENTITY/provider admission.
    pub(crate) async fn permits_redirect(
        &self,
        zone: ZoneKey,
        uri: &[u8],
        hard: Instant,
    ) -> Result<bool, Error> {
        let mut instance = Instance::new();
        let mut client = BoundedClient::<1, MAX_NAME_BYTES>::new(
            &mut instance,
            self.source.duplicate()?,
            self.limits,
        )?;
        let query = client.lookup(
            Parameters::new(
                zone,
                RecordType::RECLAIM_OIDC_REDIRECT,
                LocalOptions::DEFAULT,
            ),
            b"@",
        )?;
        loop {
            match client.drive(Some(hard)).await? {
                Progress::Answer(answer) if answer.query() == query => {
                    for record in answer.records().iter() {
                        let record = record?;
                        if record.record_type == RecordType::RECLAIM_OIDC_REDIRECT {
                            let data = record.data.strip_suffix(&[0]).unwrap_or(record.data);
                            if data == uri {
                                let _close = client.close();
                                return Ok(true);
                            }
                        }
                    }
                    let _close = client.close();
                    return Ok(false);
                }
                Progress::Lost { cause, .. } => {
                    let _close = client.close();
                    return Err(Error::GnsSource(cause));
                }
                Progress::Refused { reason, .. } => return Err(reason.into()),
                Progress::ConnectRetry { error, .. } => return Err(Error::Io(error)),
                Progress::Unavailable(error) => return Err(Error::Native(error)),
                Progress::Capacity(_) => return Err(Fault::Capacity.into()),
                Progress::WaitDeadline => return Err(Error::Deadline),
                Progress::Closed => return Err(Error::SourceLost),
                _ => {}
            }
        }
    }
}

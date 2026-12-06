//! One validated CLI request and its original DHT handle across MQ reconnects.
use crate::{Cause, output::Output};
use gnunet_dht_client_host::{
    self as dht, Client, Event, Get, GetId, HelloId, Monitor, MonitorId, OperationId, Received,
};
use gnunet_program_host::reporting::Reporter;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_wire::official::{AbsoluteTime, dht::RouteOptions};

/// Diagnostics for recorded GET routes, owned by the running query.
pub trait RouteDiagnostics {
    /// Report a diagnostic for the result without changing its delivery.
    fn diagnose(&mut self, result: dht::ipc::ResultMessage<'_>, reporter: &Reporter);
}

type Routes = Option<Box<dyn RouteDiagnostics>>;
/// Submit the original URL using the connected client and its current clock.
pub type Offer = for<'id> fn(
    &mut Client<'id>,
    &[u8],
    AbsoluteTime,
    Option<&Reporter>,
) -> Result<OperationId<'id>, Cause>;

impl Command {
    /// An absent URL requests the public HELLO. A present URL is issued once on connection.
    pub(super) fn hello(arguments: &[Vec<u8>], submit: Offer) -> Result<Self, Cause> {
        use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};
        Ok(match arguments {
            [] => Command::Hello,
            [url]
                if !url.is_empty()
                    && url.len() < MAX_MESSAGE_SIZE - HEADER_LEN
                    && !url.contains(&0) =>
            {
                Command::Submit(Submission::Offer {
                    url: url.clone(),
                    submit,
                })
            }
            [_] => return Err("HELLO URL must be nonempty and fit an official IPC frame".into()),
            _ => return Err("gnunet-dht-hello accepts at most one positional HELLO URL".into()),
        })
    }
}

/// Required fields shared by a DHT GET and PUT.
pub struct Query {
    pub(crate) key: [u8; 64],
    pub(crate) block_type: u32,
    pub(crate) replication: u32,
    pub(crate) route: RouteOptions,
}

impl Query {
    /// Read the diagnostic identity once, and only for a verbose recorded route.
    pub(super) fn get<R: RouteDiagnostics + 'static>(
        self,
        verbose: bool,
        diagnostics: impl FnOnce() -> R,
    ) -> Command {
        let routes = (verbose && self.route.contains(RouteOptions::RECORD_ROUTE))
            .then(|| Box::new(diagnostics()) as Box<dyn RouteDiagnostics>);
        Command::Get {
            query: self,
            routes,
        }
    }

    /// Validate the raw data against the official single-frame PUT.
    pub fn put(self, data: Vec<u8>, expiry: gnunet_types::RelativeTime) -> Result<Put, Cause> {
        if data.is_empty()
            || data.len() > gnunet_wire::official::MAX_MESSAGE_SIZE - dht::ipc::PUT_FIXED_LEN
            || data.contains(&0)
        {
            return Err("PUT requires nonempty NUL-free DATA fitting an official IPC frame".into());
        }
        Ok(Put {
            query: self,
            data,
            expiry,
        })
    }
}

/// A validated PUT owns its block and expiration for the lifetime of its one-shot.
pub struct Put<Expiry = gnunet_types::RelativeTime> {
    pub(super) query: Query,
    pub(super) data: Vec<u8>,
    pub(super) expiry: Expiry,
}

pub(super) enum Submission<Expiry> {
    Put(Put<Expiry>),
    Offer { url: Vec<u8>, submit: Offer },
}

pub(super) enum Command {
    Get { query: Query, routes: Routes },
    Monitor(Monitor),
    Hello,
    Submit(Submission<gnunet_types::RelativeTime>),
}

impl Command {
    pub fn streams_results(&self) -> bool {
        matches!(self, Self::Get { .. } | Self::Monitor(_))
    }

    pub fn limits(&self) -> dht::Limits {
        let mut limits = dht::Limits::default();
        limits.protocol.gets = usize::from(matches!(self, Self::Get { .. }));
        limits.protocol.monitors = usize::from(matches!(self, Self::Monitor(_)));
        limits.protocol.hellos = usize::from(matches!(self, Self::Hello));
        limits.protocol.operations = usize::from(matches!(self, Self::Submit(_)));
        limits.protocol.attempts = 2;
        limits.protocol.source_bytes = 128 * 1024;
        limits.output.frames = 2;
        limits.output.bytes = 128 * 1024;
        limits
    }

    pub fn start<'a>(
        self,
        owner: &mut Client<'a>,
        clock: &dyn RuntimeClock,
    ) -> Result<Active<'a>, Cause> {
        Ok(match self {
            Self::Get { query: q, routes } => Active::Get {
                id: owner.get(Get {
                    key: &q.key,
                    block_type: q.block_type,
                    options: u32::from(q.route.bits()),
                    replication: q.replication,
                    extended_query: &[],
                })?,
                routes,
            },
            Self::Monitor(selector) => Active::Monitor(owner.monitor(selector)?),
            Self::Hello => Active::Hello(owner.hello()?),
            Self::Submit(Submission::Put(Put {
                query,
                data,
                expiry,
            })) => {
                // GNUNET_DHT_put takes an absolute expiry before the MQ connects.
                // Retries spend the original lifetime, even if no socket exists yet.
                let expiry = if expiry.is_forever() {
                    AbsoluteTime::NEVER
                } else {
                    AbsoluteTime::from_micros(
                        clock
                            .sample()?
                            .now
                            .as_micros()
                            .saturating_add(expiry.as_micros()),
                    )
                };
                Active::Waiting(Submission::Put(Put {
                    query,
                    data,
                    expiry,
                }))
            }
            Self::Submit(Submission::Offer { url, submit }) => {
                Active::Waiting(Submission::Offer { url, submit })
            }
        })
    }
}

pub(super) enum Active<'a> {
    Get { id: GetId<'a>, routes: Routes },
    Monitor(MonitorId<'a>),
    Hello(HelloId<'a>),
    Waiting(Submission<AbsoluteTime>),
    Issued(OperationId<'a>),
}

pub(super) enum Delivery {
    Row,
    Hello,
    Ignored,
}
impl<'a> Active<'a> {
    /// Only a request still waiting for its first MQ can issue a one-shot.
    pub fn connected(
        &mut self,
        owner: &mut Client<'a>,
        clock: &dyn RuntimeClock,
        verbose: bool,
        reporter: &Reporter,
    ) -> Result<(), Cause> {
        let Self::Waiting(request) = self else {
            return Ok(());
        };
        let id = match request {
            Submission::Put(Put {
                query,
                data,
                expiry,
            }) => owner.put(dht::ipc::Put {
                key: &query.key,
                block_type: query.block_type,
                options: u32::from(query.route.bits()),
                replication: query.replication,
                expiration: *expiry,
                payload: data,
            })?,
            Submission::Offer { url, submit } => {
                submit(owner, url, clock.sample()?.now, verbose.then_some(reporter))?
            }
        };
        *self = Self::Issued(id);
        Ok(())
    }

    pub fn deliver(
        &mut self,
        received: &Received<'a>,
        output: &mut Output,
        count: u64,
        reporter: &Reporter,
    ) -> Result<Delivery, Cause> {
        match (self, received.event()) {
            (Self::Get { id, routes }, Event::Result { get, .. }) if id == get => {
                let result = received.result()?;
                output.result(result, count, routes.is_some())?;
                if let Some(check) = routes {
                    check.diagnose(result, reporter);
                }
                Ok(Delivery::Row)
            }
            (Self::Monitor(id), Event::Monitor { kind, monitors }) if monitors.contains(id) => {
                output.monitor(*kind, received.bytes(), count)?;
                Ok(Delivery::Row)
            }
            (Self::Hello(id), Event::Hello { requests }) if requests.contains(id) => {
                output.hello(received.hello_url()?)?;
                Ok(Delivery::Hello)
            }
            (_, Event::Ignored(_)) => Ok(Delivery::Ignored),
            _ => Err("DHT delivery does not belong to this command".into()),
        }
    }
}

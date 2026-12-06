//! Fixed directories, shared actual-length payload accounting and original
//! effects. No hidden resolver, process, native source or output success exists.
#[cfg(feature = "alloc")]
use crate::OwnedQuery;
use crate::{Decision, MAX_CLIENTS, MAX_DNS_BYTES, Query, wire};
use gnunet_types::Error;
mod decisions;
mod output;
mod retirement;
mod schedule;
mod storage;
mod types;
pub use schedule::ProviderRound;
use schedule::{Callbacks, Lane, Node, Schedule};
use storage::{Directory, Input, Payload, Payloads};
use types::Scope;
pub use types::{
    CallbackWork, Client, Destination, Effect, Instance, Limits, OutputPhase, Phase, PreparedReply,
    Request, Resolve, Source, Work,
};
#[derive(Clone, Copy)]
struct App {
    serial: u64,
    flags: u32,
}
#[derive(Default)]
struct AppSlot {
    owner: Option<App>,
    callbacks: Callbacks,
}
#[derive(Clone, Copy)]
struct Output {
    serial: u64,
    phase: OutputPhase,
}
#[derive(Clone, Copy, Default)]
enum Delivery<'id> {
    #[default]
    Idle,
    Selected(Client<'id>),
    Client(Client<'id>, Output),
    Source(Output),
}
impl<'id> Delivery<'id> {
    fn effect(
        self,
        request: Request<'id>,
        source: Source<'id>,
    ) -> Option<(Effect<'id>, OutputPhase)> {
        let (destination, output) = match self {
            Self::Client(client, output) => (Destination::Client(client), output),
            Self::Source(output) => (Destination::Source(source), output),
            _ => return None,
        };
        Some((
            Effect {
                request,
                serial: output.serial,
                destination,
            },
            output.phase,
        ))
    }

    const fn has_output(self) -> bool {
        matches!(self, Self::Client(..) | Self::Source(_))
    }
}
struct Row<'id> {
    serial: u64,
    source: Source<'id>,
    payload: Payload,
    phase: Phase,
    eligible: u64,
    water: u64,
    delivery: Delivery<'id>,
    resolver: Option<Resolve<'id>>,
    until: u64,
    expired: bool,
}
#[derive(Default)]
struct RequestSlot<'id> {
    owner: Option<Row<'id>>,
    ready: Node,
    expiry: gnunet_types::slot_heap::Cell,
}
/// Interception engine with heap directories and a shared payload budget.
#[cfg(feature = "alloc")]
pub type Engine<'id> = Owner<'id, 'static, 0, 0>;

/// Interception engine with inline directories and caller-owned payload storage.
pub type FixedEngine<'id, 'space, const CLIENTS: usize, const REQUESTS: usize> =
    Owner<'id, 'space, CLIENTS, REQUESTS>;

/// Shared phase machine for fixed and allocating engines.
pub struct Owner<'id, 'space, const CLIENTS: usize, const REQUESTS: usize> {
    scope: Scope<'id>,
    limits: Limits,
    apps: Directory<AppSlot, CLIENTS>,
    rows: Directory<RequestSlot<'id>, REQUESTS>,
    request_slot_mask: u64,
    schedule: Schedule,
    registered: [u64; 4],
    payloads: Payloads<'space>,
    source: Option<Source<'id>>,
    used: usize,
    last_client: u64,
}
#[cfg(feature = "alloc")]
impl<'id> Engine<'id> {
    /// Allocate bounded directories; native ports remain explicitly external.
    pub fn new(instance: &'id Instance, limits: Limits) -> Result<Self, Error> {
        check_limits(limits)?;
        Self::from_storage(
            instance,
            limits,
            Directory::shared(limits.clients)?,
            Directory::shared(limits.requests)?,
            Payloads::Shared,
        )
    }
}

impl<'id, 'space, const C: usize, const R: usize> Owner<'id, 'space, C, R> {
    /// Borrow one fixed payload lane per request without allocating memory.
    ///
    /// The first R times payload_bytes bytes are reserved for this engine and
    /// erased on retirement or drop. Any excess caller storage is untouched.
    ///
    /// # Errors
    /// Refuses unsupported capacities, size overflow, insufficient storage or
    /// allocation-domain serial exhaustion.
    pub fn with_storage(
        instance: &'id Instance,
        payload_bytes: usize,
        arena: &'space mut [u8],
    ) -> Result<Self, Error> {
        let bytes = R.checked_mul(payload_bytes).ok_or(Error::Overflow)?;
        let limits = Limits {
            clients: C,
            requests: R,
            bytes,
            payload_bytes,
        };
        check_limits(limits)?;
        let arena = arena.get_mut(..bytes).ok_or(Error::Capacity)?;
        Self::from_storage(
            instance,
            limits,
            Directory::inline(),
            Directory::inline(),
            Payloads::Fixed {
                bytes: arena,
                lane: payload_bytes,
            },
        )
    }

    fn from_storage(
        instance: &'id Instance,
        limits: Limits,
        apps: Directory<AppSlot, C>,
        rows: Directory<RequestSlot<'id>, R>,
        payloads: Payloads<'space>,
    ) -> Result<Self, Error> {
        let scope = Scope {
            domain: instance,
            serial: instance.allocate()?,
        };
        Ok(Self {
            scope,
            limits,
            apps,
            rows,
            request_slot_mask: (limits.requests as u64).next_power_of_two() - 1,
            schedule: Schedule::default(),
            registered: [0; 4],
            payloads,
            source: None,
            used: 0,
            last_client: 0,
        })
    }
    fn app(&self, c: Client<'id>) -> Result<App, Error> {
        if c.scope != self.scope {
            return Err(Error::StaleGeneration);
        }
        let app = self
            .apps
            .get(c.row)
            .and_then(|slot| slot.owner)
            .ok_or(Error::StaleGeneration)?;
        if app.serial != c.serial {
            return Err(Error::StaleGeneration);
        }
        Ok(app)
    }
    fn row(&self, r: Request<'id>) -> Result<&Row<'id>, Error> {
        if r.scope != self.scope {
            return Err(Error::StaleGeneration);
        }
        let row = self
            .rows
            .get(r.row)
            .and_then(|slot| slot.owner.as_ref())
            .ok_or(Error::StaleGeneration)?;
        if row.serial != r.serial {
            return Err(Error::StaleGeneration);
        }
        Ok(row)
    }
    fn row_mut(&mut self, r: Request<'id>) -> Result<&mut Row<'id>, Error> {
        self.row(r)?;
        self.rows[r.row]
            .owner
            .as_mut()
            .ok_or(Error::StaleGeneration)
    }
    fn handle(&self, row: usize) -> Result<Request<'id>, Error> {
        Ok(Request {
            scope: self.scope,
            row,
            serial: self.rows[row]
                .owner
                .as_ref()
                .ok_or(Error::StaleGeneration)?
                .serial,
        })
    }
    /// Mint only after actual original native source ownership was attached. This
    /// is source identity, not proof that routing/interception setup is finished.
    pub fn attach_source(&mut self) -> Result<Source<'id>, Error> {
        if self.source.is_some() {
            return Err(Error::Conflict);
        }
        let source = Source {
            scope: self.scope,
            serial: self.scope.domain.allocate()?,
        };
        self.source = Some(source);
        Ok(source)
    }
    /// Actual accepted MQ allocation; INIT flags initially zero as official.
    pub fn attach_client(&mut self) -> Result<Client<'id>, Error> {
        self.attach_client_with(|_| Ok(()))
            .map(|(client, ())| client)
    }

    /// Prepare host storage for the original client before publishing its token.
    /// The proposed slot grants no client authority on its own.
    ///
    /// # Errors
    /// Returns capacity, serial exhaustion or preparation errors without attaching a client.
    pub fn attach_client_with<T>(
        &mut self,
        prepare: impl FnOnce(usize) -> Result<T, Error>,
    ) -> Result<(Client<'id>, T), Error> {
        let row = self
            .apps
            .iter()
            .position(|slot| slot.owner.is_none())
            .ok_or(Error::Capacity)?;
        let serial = self.scope.domain.allocate()?;
        let storage = prepare(row)?;
        self.apps[row].owner = Some(App { serial, flags: 0 });
        self.last_client = serial;
        Ok((
            Client {
                scope: self.scope,
                row,
                serial,
            },
            storage,
        ))
    }
    /// Actual decoded original INIT, with raw future flag bits preserved.
    pub fn init(&mut self, client: Client<'id>, flags: u32) -> Result<(), Error> {
        let mut app = self.app(client)?;
        let changed = flags ^ app.flags;
        let bit = 1u64 << client.row;
        for (registered, flag) in self.registered.iter_mut().zip(CALLBACK_FLAGS) {
            if changed & flag != 0 {
                *registered ^= bit;
            }
        }
        app.flags = flags;
        self.apps[client.row].owner = Some(app);
        Ok(())
    }
    fn mask(&self, phase: Phase) -> u64 {
        match phase {
            Phase::RequestMonitor => self.registered[0],
            Phase::PreResolution => self.registered[1],
            Phase::PostResolution => self.registered[2],
            Phase::ResponseMonitor => self.registered[3],
            _ => 0,
        }
    }
    fn enter(&mut self, r: Request<'id>, phase: Phase) -> Result<(), Error> {
        let mask = self.mask(phase);
        let water = self.last_client;
        let row = self.row_mut(r)?;
        row.phase = phase;
        row.eligible = mask;
        row.water = water;
        row.delivery = Delivery::Idle;
        self.refresh(r.row);
        Ok(())
    }
    /// Admit a validated DNS query from the original attached source. Duplicate
    /// DNS transaction IDs remain independent requests; native reply authority
    /// and endpoint/scope metadata stay with that source.
    ///
    /// # Errors
    /// Refuses a retired or foreign source, an invalid deadline, payload or
    /// request capacity exhaustion, and allocation-domain serial exhaustion.
    pub fn intercept(
        &mut self,
        source: Source<'id>,
        query: Query<'_>,
        now: u64,
        until: u64,
    ) -> Result<Request<'id>, Error> {
        self.intercept_with(source, query, now, until, |_| Ok(()))
    }

    /// Admit a query after the host reserves parallel storage for its slot.
    /// The reservation receives only an index, which grants no request authority.
    ///
    /// # Errors
    /// Preserves query validation, reservation and allocation failures. An
    /// unused reservation may remain if payload admission fails afterwards.
    pub fn intercept_with(
        &mut self,
        source: Source<'id>,
        query: Query<'_>,
        now: u64,
        until: u64,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<Request<'id>, Error> {
        self.intercept_input_with(source, Input::Borrowed(query), now, until, reserve)
    }

    /// Admit a validated, owned DNS body after reserving the host's slot.
    /// Heap storage adopts the original allocation and charges its capacity.
    /// Fixed storage copies the body into its original lane.
    ///
    /// # Errors
    /// Preserves the refusals of [`Self::intercept_with`]. A heap admission
    /// also refuses an allocation that exceeds the remaining capacity budget.
    /// A refused body is erased when its allocation is dropped.
    #[cfg(feature = "alloc")]
    pub fn intercept_owned_with(
        &mut self,
        source: Source<'id>,
        query: OwnedQuery,
        now: u64,
        until: u64,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<Request<'id>, Error> {
        self.intercept_input_with(source, Input::Owned(query), now, until, reserve)
    }

    fn intercept_input_with(
        &mut self,
        source: Source<'id>,
        input: Input<'_>,
        now: u64,
        until: u64,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<Request<'id>, Error> {
        if self.source != Some(source) {
            return Err(Error::StaleGeneration);
        }
        if now >= until || until == u64::MAX {
            return Err(Error::Deadline);
        }
        if input.bytes().len() > self.limits.payload_bytes {
            return Err(Error::TooLarge);
        }
        let row = self.vacant_request().ok_or(Error::Capacity)?;
        reserve(row)?;
        let free = self.free_bytes();
        let serial = self
            .scope
            .domain
            .allocate_in_slot(row, self.request_slot_mask)?;
        let payload = self.payloads.insert(row, free, input)?;
        self.occupy_request(row);
        let r = Request {
            scope: self.scope,
            row,
            serial,
        };
        let mask = self.mask(Phase::RequestMonitor);
        self.used += payload.charge();
        self.rows[row].owner = Some(Row {
            serial,
            source,
            payload,
            phase: Phase::RequestMonitor,
            eligible: mask,
            water: self.last_client,
            delivery: Delivery::Idle,
            resolver: None,
            until,
            expired: false,
        });
        self.refresh(row);
        self.update_expiry(row);
        Ok(r)
    }
    /// Original finite deadline metadata.
    pub fn deadline(&self, r: Request<'id>) -> Result<u64, Error> {
        Ok(self.row(r)?.until)
    }
    /// Exact current original DNS bytes for actual provider submission.
    pub fn payload(&self, r: Request<'id>) -> Result<&[u8], Error> {
        self.payloads.get(r.row, &self.row(r)?.payload)
    }
    /// Pure lookup of the next bounded requirement. Phase transitions use actual
    /// prior results; current phase's client bitmap freezes eligibility at entry.
    pub fn next_work(&mut self, r: Request<'id>) -> Result<Work<'id>, Error> {
        self.next_work_with_post(r, &mut [], |_, _| Ok(None))
    }

    /// Advance with an optional in-process response transformer. After all
    /// eligible POST clients finish, invoke it with the exact current reply
    /// and caller scratch. An optional replacement becomes the original
    /// RESPONSE_MONITOR and source payload. A failure leaves the request in
    /// POST for the caller to abort or retry. Other transitions never call it.
    pub fn next_work_with_post(
        &mut self,
        r: Request<'id>,
        scratch: &mut [u8],
        post: impl FnOnce(&[u8], &mut [u8]) -> Result<Option<usize>, Error>,
    ) -> Result<Work<'id>, Error> {
        let mut post = Some(post);
        for _ in 0..6 {
            let row = self.row(r)?;
            if row.expired || row.phase == Phase::Dropped {
                if let Some((effect, _)) = row.delivery.effect(r, row.source) {
                    return Ok(Work::Close(effect.destination));
                }
                if let Some(job) = row.resolver {
                    return Ok(Work::Cancel(job));
                }
                return Ok(Work::Retire(r));
            }
            if row.delivery.has_output() {
                return Err(Error::WouldBlock);
            }
            if row.phase == Phase::Resolver {
                return if row.resolver.is_some() {
                    Err(Error::WouldBlock)
                } else {
                    Ok(Work::Resolve(r))
                };
            }
            if row.phase == Phase::Output {
                return Ok(Work::Source {
                    request: r,
                    source: row.source,
                });
            }
            if let Lane::Ready(index) = self.rows[r.row].ready.lane {
                let client = self.client_at(usize::from(index))?;
                self.row_mut(r)?.delivery = Delivery::Selected(client);
                return Ok(Work::Client { request: r, client });
            }
            let phase = match self.row(r)?.phase {
                Phase::RequestMonitor => Phase::PreResolution,
                Phase::PreResolution => Phase::Resolver,
                Phase::PostResolution => {
                    let transform = post.take().ok_or(Error::Conflict)?;
                    if let Some(used) = transform(self.payload(r)?, scratch)? {
                        self.replace(r, scratch.get(..used).ok_or(Error::Capacity)?)?;
                    }
                    Phase::ResponseMonitor
                }
                Phase::ResponseMonitor => Phase::Output,
                _ => return Err(Error::Conflict),
            };
            self.enter(r, phase)?;
        }
        Err(Error::Conflict)
    }

    fn free_bytes(&self) -> usize {
        self.limits.bytes.saturating_sub(self.used)
    }
}

fn check_limits(limits: Limits) -> Result<(), Error> {
    if !(1..=MAX_CLIENTS).contains(&limits.clients)
        || limits.requests == 0
        || u32::try_from(limits.requests).is_err()
        || !(12..=MAX_DNS_BYTES).contains(&limits.payload_bytes)
        || limits.bytes < limits.payload_bytes
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

const CALLBACK_FLAGS: [u32; 4] = [
    wire::REQUEST_MONITOR,
    wire::PRE_RESOLUTION,
    wire::POST_RESOLUTION,
    wire::RESPONSE_MONITOR,
];

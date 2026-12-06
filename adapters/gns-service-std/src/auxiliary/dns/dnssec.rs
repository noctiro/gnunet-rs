//! Original-budget DNSSEC owner for authenticated GNS2DNS delegations.
//! Native exchanges remain in the parent's original Run; AD grants no trust.
mod answer;
mod roots;
#[cfg(test)]
mod tests;
mod validation;

use answer::Resolution;
use validation::find;

use super::{
    Budget, Error, Inner, OperationFuture, OwnedQuery, OwnedRecord, Query, QueryFlags,
    RecursiveDns, Reply, Run, Secure, Shared, address, address_data, cooperate, copy_slice, kind,
    push_server, suffix, terminal, valid_server, wire_name,
};
use crate::{
    Bounds, Operation, Value,
    dependencies::{Error as NativeError, Report},
};
use gnunet_dns::{
    Name, Type,
    dnssec::{self as core, denial},
};
use gnunet_gns::{DnsAttempt, Record, RecordFlags};
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as Fault;
use std::{
    borrow::Cow, cell::Cell, future::Future, marker::PhantomData, net::SocketAddr, pin::Pin,
    sync::Arc,
};

/// Explicit native validation resources; every operation also keeps the original
/// parent DNS exchange/depth/packet limits and the original absolute Bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum actual signature/digest/SHA-1 calls across this original query.
    pub crypto_operations: usize,
    /// Original consumable denial scanning/copying budget.
    pub denial_steps: usize,
    /// Original consumable NSEC3 SHA-1-call budget.
    pub denial_hashes: usize,
    /// Extra NSEC3 iterations allowed by local policy; zero follows RFC 9276.
    pub nsec3_iterations: u16,
    /// Maximum actual-size canonical signature workspace.
    pub scratch_bytes: usize,
    /// Maximum actual signed zone cuts crossed in one chain.
    pub zones: usize,
    /// Operator/vendor root DS records, used only after a real anchor change.
    pub root_ds: &'static [&'static [u8]],
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            crypto_operations: 4096,
            denial_steps: 16 * 1024 * 1024,
            denial_hashes: 2048,
            nsec3_iterations: 0,
            scratch_bytes: 8 * 1024 * 1024,
            zones: 32,
            root_ds: roots::CURRENT,
        }
    }
}
impl RecursiveDns {
    /// Install actual DNSKEY/RRSIG/denial verification on this same DNS factory.
    /// No socket, thread, task, broker or key is created by this constructor.
    pub fn with_dnssec(mut self, limits: Limits) -> Result<Self, Error> {
        if self.shared.limits.bytes < 512
            || limits.crypto_operations == 0
            || limits.denial_steps == 0
            || limits.denial_hashes == 0
            || limits.scratch_bytes == 0
            || limits.scratch_bytes > 8 * 1024 * 1024
            || limits.zones == 0
            || limits.root_ds.len() > 64
        {
            return Err(Fault::InvalidInput.into());
        }
        for ds in limits.root_ds {
            check_ds(ds)?;
        }
        self.security = Some(Arc::new(Validator {
            shared: self.shared.clone(),
            limits,
        }));
        Ok(self)
    }
}
struct Validator {
    shared: Arc<Shared>,
    limits: Limits,
}
impl Secure for Validator {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.shared.clock.clone()
    }
    fn query<'id>(
        &self,
        request: DnsAttempt,
        bounds: Bounds,
    ) -> Result<
        Box<dyn Operation<Error = NativeError<'id>, Report = Report<'id>> + 'id>,
        NativeError<'id>,
    > {
        super::super::guard(bounds)?;
        let run = Run::new(self.shared.clone(), bounds);
        let state = run.state.clone();
        let budget = run
            .budget(request.remaining_steps())
            .map_err(NativeError::Dns)?;
        let mut task = Task {
            run,
            limits: self.limits,
            budget,
            crypto_left: Cell::new(self.limits.crypto_operations),
            denial_work: denial::Work::new(self.limits.denial_steps, self.limits.denial_hashes),
        };
        let future: OperationFuture = Box::pin(async move {
            let records = task.resolve(request).await?;
            Ok(Value::Records {
                records,
                spent: task.budget.spent(),
            })
        });
        super::super::guard(bounds)?;
        // The original parent Query::Inner::Secured owns the one actual permit.
        // This nested owner uses the same retirement/trace implementation only.
        Ok(Box::new(Query {
            inner: Inner::Owned(OwnedQuery {
                future: Some(future),
                permit: None,
                bounds,
                alarm: None,
                state: Some(state),
                closing: false,
                lifetime: PhantomData,
            }),
        }))
    }
}

enum AnchorRecord<'data> {
    Ds(Cow<'data, [u8]>),
    Dnskey(&'data [u8]),
}
impl AnchorRecord<'_> {
    fn borrow(&self) -> core::Anchor<'_> {
        match self {
            Self::Ds(data) => core::Anchor::Ds(data),
            Self::Dnskey(data) => core::Anchor::Dnskey(data),
        }
    }
}
struct AnchorData<'data> {
    records: Vec<AnchorRecord<'data>>,
    expires: u64,
}
struct Route {
    zone: Vec<u8>,
    servers: Vec<SocketAddr>,
    recursive: bool,
}
struct Anchor<'data> {
    zone: Vec<u8>,
    trust: Arc<AnchorData<'data>>,
    route: Route,
}
struct Keys<'data> {
    zone: Vec<u8>,
    trust: Arc<AnchorData<'data>>,
    records: Vec<OwnedRecord>,
}
enum Chain<'data> {
    Secure(Keys<'data>),
    Insecure { expires: u64 },
}
struct Fetched {
    reply: Reply,
    server: SocketAddr,
}
enum DsResult {
    Cut(Arc<AnchorData<'static>>),
    NotCut,
    NameAbsent,
    Insecure(u64),
    Alias,
}
struct Task {
    run: Run,
    limits: Limits,
    budget: Budget,
    crypto_left: Cell<usize>,
    denial_work: denial::Work,
}
type FetchFuture<'a> = Pin<Box<dyn Future<Output = Result<Fetched, Error>> + 'a>>;

impl Task {
    async fn resolve(&mut self, request: DnsAttempt) -> Result<Vec<Record>, Error> {
        let question = request.question();
        let mut name = wire_name(question.name())?;
        let authority = wire_name(question.authority())?;
        let security = question.security();
        if !suffix(&name, &authority) || security.is_empty() {
            return Err(Fault::InvalidInput.into());
        }
        let wanted = kind(question.record_type())?;
        // RFC 4035 section 2.2: RRSIGs do not form RRsets and must not be
        // signed themselves. RFC 8482 section 7 leaves standalone QTYPE=RRSIG
        // behavior unspecified. This required-security API rejects that query
        // explicitly; it never authenticates metadata through a packet AD bit
        // or fabricates an RRSIG-over-RRSIG chain.
        if matches!(wanted, 0 | 41 | 46 | 249..=254) {
            return Err(Fault::Unsupported.into());
        }
        let now = self.run.now(self.run.bounds.until())?.as_micros();
        let server = SocketAddr::new(request.server(), self.run.shared.limits.port);
        valid_server(server)?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(security.len())
            .map_err(Error::allocation)?;
        let mut expires = u64::MAX;
        for record in security {
            self.run.native(self.run.bounds.hard())?;
            let end = if record.flags.contains(RecordFlags::RELATIVE_EXPIRATION) {
                now.saturating_add(record.expiration_time)
            } else {
                record.expiration_time
            };
            if end <= now {
                continue;
            }
            let anchor = match u16::try_from(record.record_type.value()).map(Type) {
                Ok(Type::DS) => {
                    check_ds(&record.data)?;
                    AnchorRecord::Ds(Cow::Borrowed(&record.data))
                }
                Ok(Type::DNSKEY) => {
                    let _ = core::Dnskey::parse(&record.data)?;
                    AnchorRecord::Dnskey(&record.data)
                }
                _ => return Err(Fault::Unsupported.into()),
            };
            expires = expires.min(end);
            records.push(anchor);
        }
        if records.is_empty() {
            return Err(Fault::Deadline.into());
        }
        let anchor = Anchor {
            route: Route {
                zone: copy_slice(&authority)?,
                servers: vec![server],
                recursive: false,
            },
            zone: authority,
            trust: Arc::new(AnchorData { records, expires }),
        };
        // Authenticate the original namespace before allowing a CNAME to
        // select a different DNS anchor.
        let mut original_keys = Some(
            self.load_keys(&anchor.zone, anchor.trust.clone(), &anchor.route)
                .await?,
        );
        let mut seen = Vec::new();
        let mut alias_cap = u64::MAX;
        let mut all_secure = true;
        loop {
            self.run.now(self.run.bounds.until())?;
            if seen.contains(&name) || seen.len() >= self.run.shared.limits.depth {
                return Err(Fault::Capacity.into());
            }
            seen.try_reserve(1).map_err(Error::allocation)?;
            seen.push(copy_slice(&name)?);
            let parent_query = wanted == 43 && name != [0];
            let chain_name = if parent_query {
                parent_wire(&name)?
            } else {
                &name
            };
            let original = suffix(chain_name, &anchor.zone);
            let root;
            let selected = if original {
                &anchor
            } else {
                root = self.root_anchor()?;
                &root
            };
            let keys = if original {
                match original_keys.take() {
                    Some(keys) => keys,
                    None => {
                        self.load_keys(&selected.zone, selected.trust.clone(), &selected.route)
                            .await?
                    }
                }
            } else {
                self.load_keys(&selected.zone, selected.trust.clone(), &selected.route)
                    .await?
            };
            let chain = self.chain_to(chain_name, keys, &selected.route).await?;
            let fetched = self
                .fetch(copy_slice(&name)?, wanted, &selected.route, 0)
                .await?;
            let decision = match chain {
                Chain::Secure(keys) => {
                    self.secure_decision(&keys, fetched, &name, Type(wanted), alias_cap)?
                }
                Chain::Insecure { expires } => {
                    all_secure = false;
                    self.run.state.trace.borrow_mut().dnssec_insecure = true;
                    self.insecure_decision(
                        fetched,
                        &name,
                        wanted,
                        &selected.zone,
                        alias_cap.min(expires),
                    )?
                }
            };
            match decision {
                Resolution::Answer(records) => {
                    self.run.state.trace.borrow_mut().dnssec_verified = all_secure;
                    return Ok(records);
                }
                Resolution::Negative => {
                    self.run.state.trace.borrow_mut().dnssec_verified = all_secure;
                    return Ok(Vec::new());
                }
                Resolution::Alias { target, expires } => {
                    alias_cap = alias_cap.min(expires);
                    name = target;
                }
            }
        }
    }

    fn root_anchor(&self) -> Result<Anchor<'static>, Error> {
        if self.limits.root_ds.is_empty() {
            return Err(Fault::NotReady.into());
        }
        let bootstrap = self.run.bootstrap()?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(self.limits.root_ds.len())
            .map_err(Error::allocation)?;
        for &raw in self.limits.root_ds {
            records.push(AnchorRecord::Ds(Cow::Borrowed(raw)));
        }
        Ok(Anchor {
            zone: vec![0],
            trust: Arc::new(AnchorData {
                records,
                expires: u64::MAX,
            }),
            route: Route {
                zone: vec![0],
                servers: copy_slice(bootstrap)?,
                recursive: self.run.shared.limits.bootstrap_recursion_desired,
            },
        })
    }

    async fn load_keys<'data>(
        &mut self,
        zone: &[u8],
        trust: Arc<AnchorData<'data>>,
        route: &Route,
    ) -> Result<Keys<'data>, Error> {
        let fetched = self.fetch(copy_slice(zone)?, 48, route, 0).await?;
        if fetched.reply.code != 0 {
            return Err(Error::response_code(fetched.reply.code));
        }
        let mut records = Vec::new();
        records
            .try_reserve_exact(fetched.reply.answers.len())
            .map_err(Error::allocation)?;
        for record in fetched.reply.answers {
            if record.name == zone && record.class == 1 && matches!(record.kind, 46 | 48) {
                records.push(record);
            }
        }
        let material = Keys {
            zone: copy_slice(zone)?,
            trust,
            records,
        };
        self.validate(&material, None, |_| Ok(()))?;
        Ok(material)
    }

    async fn chain_to<'data>(
        &mut self,
        target: &[u8],
        mut keys: Keys<'data>,
        route: &Route,
    ) -> Result<Chain<'data>, Error> {
        if !suffix(target, &keys.zone) {
            return Err(Fault::Authentication.into());
        }
        let count = Name::from_wire(target)?.labels().count();
        let first = Name::from_wire(&keys.zone)?.labels().count();
        let mut zones = 1;
        for labels in first + 1..=count {
            self.run.now(self.run.bounds.until())?;
            let candidate = keep_wire_labels(target, labels)?;
            let fetched = self.fetch(copy_slice(candidate)?, 43, route, 0).await?;
            match self.ds_result(&keys, &fetched.reply, candidate)? {
                DsResult::Cut(ds) => {
                    zones += 1;
                    if zones > self.limits.zones {
                        return Err(Fault::Capacity.into());
                    }
                    keys = self.load_keys(candidate, ds, route).await?;
                }
                DsResult::Insecure(expires) => return Ok(Chain::Insecure { expires }),
                DsResult::NameAbsent | DsResult::Alias => break,
                DsResult::NotCut => {}
            }
        }
        Ok(Chain::Secure(keys))
    }

    fn ds_result(
        &mut self,
        keys: &Keys<'_>,
        reply: &Reply,
        name: &[u8],
    ) -> Result<DsResult, Error> {
        self.validate(keys, Some(reply), |validation| {
            let (groups, now) = (validation.groups, validation.now);
            if !matches!(reply.code, 0 | 3) {
                return Err(Error::response_code(reply.code));
            }
            if let Some(group) = find(groups, name, 43) {
                if reply.code != 0 {
                    return Err(Fault::Authentication.into());
                }
                let validated = validation.verify(group)?;
                if validated.wildcard() {
                    return Err(Fault::Authentication.into());
                }
                let mut records = Vec::new();
                records
                    .try_reserve_exact(group.records.len())
                    .map_err(Error::allocation)?;
                for raw in &group.records {
                    check_ds(raw)?;
                    records.push(AnchorRecord::Ds(Cow::Owned(copy_slice(raw)?)));
                }
                return Ok(DsResult::Cut(Arc::new(AnchorData {
                    records,
                    expires: expires(now, validated.ttl()),
                })));
            }
            // An authenticated CNAME/DNAME cannot simultaneously be a DS
            // delegation. Do not chase that alias as a new trust anchor.
            let alias = groups
                .iter()
                .filter(|group| {
                    group.kind == 39 && group.owner != name && suffix(name, group.owner)
                })
                .max_by_key(|group| group.owner.len())
                .or_else(|| find(groups, name, 5));
            if let Some(group) = alias {
                validation.positive_ttl(group)?;
                return Ok(if group.kind == 5 {
                    DsResult::NotCut
                } else {
                    DsResult::Alias
                });
            }
            let proof = validation.prove_negative(name, 43, reply.code == 3)?;
            if reply.code == 3 {
                if proof.security() == denial::Security::InsecureOptOut {
                    return Ok(DsResult::Insecure(expires(now, proof.ttl())));
                }
                return Ok(DsResult::NameAbsent);
            }
            if proof.delegation() {
                return Ok(DsResult::Insecure(expires(now, proof.ttl())));
            }
            Ok(DsResult::NotCut)
        })
    }

    fn fetch<'a>(
        &'a mut self,
        name: Vec<u8>,
        kind: u16,
        route: &'a Route,
        depth: usize,
    ) -> FetchFuture<'a> {
        Box::pin(async move {
            if depth >= self.run.shared.limits.depth {
                return Err(Fault::Capacity.into());
            }
            let mut servers = copy_slice(&route.servers)?;
            let mut zone = copy_slice(&route.zone)?;
            let mut recursive = route.recursive;
            let mut referrals = 0;
            let mut unresolved = Vec::new();
            loop {
                self.run.now(self.run.bounds.until())?;
                let mut last = None;
                let mut following = None;
                'candidate: for server in &servers {
                    for _ in 0..self.run.shared.limits.attempts {
                        let reply = match self
                            .run
                            .exchange(
                                &name,
                                kind,
                                *server,
                                &mut self.budget,
                                self.run.bounds.until(),
                                QueryFlags {
                                    recursion_desired: recursive,
                                    dnssec: true,
                                },
                            )
                            .await
                        {
                            Ok(reply) => reply,
                            Err(error) => {
                                if terminal(&error, &self.budget) {
                                    if let Some(old) = last.take() {
                                        self.run.retain(old);
                                    }
                                    return Err(error);
                                }
                                if let Some(old) = last.replace(error) {
                                    self.run.retain(old);
                                }
                                continue;
                            }
                        };
                        if !matches!(reply.code, 0 | 3) {
                            if let Some(old) = last.replace(Error::response_code(reply.code)) {
                                self.run.retain(old);
                            }
                            continue;
                        }
                        let terminal = reply.code == 3
                            || reply.answers.iter().any(|record| {
                                record.class == 1
                                    && ((record.name == name
                                        && (record.kind == kind
                                            || kind == 255
                                            || record.kind == 5))
                                        || (record.kind == 39
                                            && record.name != name
                                            && suffix(&name, &record.name)))
                            })
                            || reply.authority.iter().any(|record| {
                                record.class == 1 && record.kind == 6 && suffix(&name, &record.name)
                            })
                            || (kind == 43
                                && reply.authority.iter().any(|record| {
                                    record.class == 1 && matches!(record.kind, 47 | 50)
                                }));
                        if terminal {
                            if let Some(error) = last {
                                self.run.retain(error);
                            }
                            return Ok(Fetched {
                                reply,
                                server: *server,
                            });
                        }
                        if let Some(referral) = referral(
                            &reply,
                            &name,
                            &zone,
                            self.run.shared.limits.servers,
                            self.run.shared.limits.port,
                        )? {
                            following = Some(referral);
                            break 'candidate;
                        }
                        if let Some(old) = last.replace(Fault::NotFound.into()) {
                            self.run.retain(old);
                        }
                    }
                }
                let Some((next_zone, names, mut addresses)) = following else {
                    if !unresolved.is_empty() {
                        if let Some(old) = last.take() {
                            self.run.retain(old);
                        }
                        servers = self
                            .resolve_names(std::mem::take(&mut unresolved), depth)
                            .await?;
                        continue;
                    }
                    return Err(last.unwrap_or_else(|| Fault::NotFound.into()));
                };
                referrals += 1;
                if referrals >= self.run.shared.limits.depth {
                    return Err(Fault::Capacity.into());
                }
                if let Some(error) = last {
                    self.run.retain(error);
                }
                if addresses.is_empty() {
                    addresses = self.resolve_names(names, depth).await?;
                    unresolved.clear();
                } else {
                    // Try real in-bailiwick glue before spending the same work
                    // on out-of-bailiwick names; retain the latter as fallback.
                    unresolved = names;
                }
                servers = addresses;
                zone = next_zone;
                recursive = false;
                cooperate().await;
            }
        })
    }

    async fn resolve_names(
        &mut self,
        names: Vec<Vec<u8>>,
        depth: usize,
    ) -> Result<Vec<SocketAddr>, Error> {
        let bootstrap = self.run.bootstrap()?;
        let mut addresses = Vec::new();
        let mut last = None;
        for ns in names {
            if addresses.len() == self.run.shared.limits.servers {
                break;
            }
            // These unauthenticated address results are only routing hints.
            for family in [1, 28] {
                let result = self
                    .run
                    .resolve(
                        super::Question {
                            name: Cow::Borrowed(&ns),
                            kind: family,
                            recursion_desired: self.run.shared.limits.bootstrap_recursion_desired,
                        },
                        Cow::Borrowed(bootstrap),
                        Cow::Borrowed(&[0]),
                        &mut self.budget,
                        depth + 1,
                        self.run.bounds.until(),
                    )
                    .await;
                match result {
                    Ok(records) => {
                        for record in records {
                            if let Some(ip) =
                                address_data(record.record_type.value(), &record.data)?
                            {
                                push_server(
                                    &mut addresses,
                                    SocketAddr::new(ip, self.run.shared.limits.port),
                                    self.run.shared.limits.servers,
                                )?;
                            }
                        }
                    }
                    Err(error) => {
                        if terminal(&error, &self.budget) {
                            if let Some(old) = last.take() {
                                self.run.retain(old);
                            }
                            return Err(error);
                        }
                        if let Some(old) = last.replace(error) {
                            self.run.retain(old);
                        }
                    }
                }
            }
        }
        if addresses.is_empty() {
            return Err(last.unwrap_or_else(|| Fault::NotFound.into()));
        }
        if let Some(error) = last {
            self.run.retain(error);
        }
        Ok(addresses)
    }
}

type Referral = (Vec<u8>, Vec<Vec<u8>>, Vec<SocketAddr>);
fn referral(
    reply: &Reply,
    name: &[u8],
    zone: &[u8],
    maximum: usize,
    port: u16,
) -> Result<Option<Referral>, Error> {
    let closest = reply
        .authority
        .iter()
        .filter(|record| {
            record.class == 1
                && record.kind == 2
                && record.name.len() > zone.len()
                && suffix(name, &record.name)
                && suffix(&record.name, zone)
        })
        .map(|record| record.name.len())
        .max();
    let Some(closest) = closest else {
        return Ok(None);
    };
    let mut names = Vec::new();
    let mut next = None;
    for record in reply.authority.iter().filter(|record| {
        record.class == 1
            && record.kind == 2
            && record.name.len() == closest
            && suffix(name, &record.name)
    }) {
        let target = record.target.as_ref().ok_or(Fault::Malformed)?;
        if !names.contains(target) {
            if names.len() == maximum {
                return Err(Fault::Capacity.into());
            }
            names.try_reserve(1).map_err(Error::allocation)?;
            names.push(copy_slice(target)?);
        }
        if next.is_none() {
            next = Some(copy_slice(&record.name)?);
        }
    }
    let next = next.ok_or(Fault::Malformed)?;
    let mut addresses = Vec::new();
    for ns in &names {
        if suffix(ns, &next) {
            for record in reply
                .additional
                .iter()
                .filter(|record| record.class == 1 && record.name == *ns)
            {
                if let Some(ip) = address(record)? {
                    push_server(&mut addresses, SocketAddr::new(ip, port), maximum)?;
                }
            }
        }
    }
    Ok(Some((next, names, addresses)))
}
fn check_ds(raw: &[u8]) -> Result<(), Error> {
    if raw.len() < 4 {
        return Err(Fault::Malformed.into());
    }
    let length = match raw[3] {
        1 => 24,
        2 => 36,
        4 => 52,
        _ if raw.len() > 4 => return Ok(()),
        _ => return Err(Fault::Malformed.into()),
    };
    if raw.len() != length {
        return Err(Fault::Malformed.into());
    }
    Ok(())
}
fn expires(now: u64, ttl: u32) -> u64 {
    now.saturating_add(u64::from(ttl) * 1_000_000)
}
fn parent_wire(name: &[u8]) -> Result<&[u8], Error> {
    Name::from_wire(name)?;
    if name[0] == 0 {
        return Err(Fault::InvalidInput.into());
    }
    Ok(&name[usize::from(name[0]) + 1..])
}
fn keep_wire_labels(mut name: &[u8], labels: usize) -> Result<&[u8], Error> {
    let count = Name::from_wire(name)?.labels().count();
    if labels > count {
        return Err(Fault::InvalidInput.into());
    }
    for _ in labels..count {
        name = parent_wire(name)?;
    }
    Ok(name)
}

//! One immutable GNS2DNS question and its ordered server selection.

use crate::{Error, Record, RecordType, records::text};
use alloc::{string::String, vec, vec::Vec};
use core::{fmt, net::IpAddr};
use triomphe::Arc;

/// One DNS question bound to an authenticated GNS2DNS record set.
///
/// Cloning retains the existing allocation; names and trust records are immutable.
#[derive(Clone)]
pub struct DnsQuestion(Arc<Binding>);

struct Binding {
    name: String,
    authority: String,
    record_type: RecordType,
    security: Vec<Record>,
}

impl DnsQuestion {
    pub(super) fn new(
        name: String,
        authority: String,
        record_type: RecordType,
        security: Vec<Record>,
    ) -> Result<Self, Error> {
        Arc::try_new(Binding {
            name,
            authority,
            record_type,
            security,
        })
        .map(Self)
        .map_err(|_| Error::Capacity)
    }

    /// Full IDNA ASCII question, including any unresolved GNS labels.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.0.name
    }

    /// Original delegated DNS namespace for referral and trust anchor scope.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.0.authority
    }

    /// Original desired record type.
    #[must_use]
    pub fn record_type(&self) -> RecordType {
        self.0.record_type
    }

    /// Security records authenticated at the original GNS authority.
    #[must_use]
    pub fn security(&self) -> &[Record] {
        &self.0.security
    }
}

impl fmt::Debug for DnsQuestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsQuestion")
            .field("record_type", &self.record_type())
            .field("security_records", &self.security().len())
            .finish_non_exhaustive()
    }
}

/// The selected server and work allowance for one DNS dependency effect.
#[derive(Clone, Debug)]
pub struct DnsAttempt {
    question: DnsQuestion,
    server: IpAddr,
    remaining_steps: u32,
}

impl DnsAttempt {
    /// Shared question and original trust boundary.
    #[must_use]
    pub const fn question(&self) -> &DnsQuestion {
        &self.question
    }

    /// Actual server selected for this attempt.
    #[must_use]
    pub const fn server(&self) -> IpAddr {
        self.server
    }

    /// Work available to the DNS dependency.
    #[must_use]
    pub const fn remaining_steps(&self) -> u32 {
        self.remaining_steps
    }
}

pub(super) struct Bridge {
    question: DnsQuestion,
    targets: vec::IntoIter<Destination>,
    addresses: Vec<IpAddr>,
    next_address: usize,
}

pub(super) enum Destination {
    Address(IpAddr),
    Hostname(String),
}

impl Destination {
    pub(super) fn parse(target: &str) -> Result<Self, Error> {
        if let Ok(address) = target.parse() {
            return Ok(Self::Address(address));
        }
        Ok(Self::Hostname(text(target)?))
    }
}

impl Bridge {
    pub(super) fn new(question: DnsQuestion, targets: Vec<Destination>) -> Self {
        Self {
            question,
            targets: targets.into_iter(),
            addresses: Vec::new(),
            next_address: 0,
        }
    }

    pub(super) fn next(&mut self) -> Option<Destination> {
        if let Some(&address) = self.addresses.get(self.next_address) {
            self.next_address += 1;
            return Some(Destination::Address(address));
        }
        self.clear_addresses();
        self.targets.next()
    }

    pub(super) fn attempt(&self, server: IpAddr, remaining_steps: u32) -> DnsAttempt {
        DnsAttempt {
            question: self.question.clone(),
            server,
            remaining_steps,
        }
    }

    pub(super) fn clear_addresses(&mut self) {
        self.addresses.clear();
        self.next_address = 0;
    }

    pub(super) fn set_addresses(&mut self, addresses: &[IpAddr]) -> Result<(), Error> {
        self.clear_addresses();
        self.addresses
            .try_reserve_exact(addresses.len())
            .map_err(|_| Error::Capacity)?;
        self.addresses.extend_from_slice(addresses);
        Ok(())
    }

    pub(super) fn push_address(&mut self, address: IpAddr, maximum: usize) -> Result<(), Error> {
        if self.addresses.len() >= maximum {
            return Err(Error::Capacity);
        }
        self.addresses.try_reserve(1).map_err(|_| Error::Capacity)?;
        self.addresses.push(address);
        Ok(())
    }
}

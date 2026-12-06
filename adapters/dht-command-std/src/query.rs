//! Command-line options for DHT keys, monitor filters and routed requests.
use crate::{Cause, Options, Query, key};
use gnunet_dht_client_host::Monitor;
use gnunet_program_host::helpers::{self, Target};
use gnunet_types::BlockType;
use gnunet_wire::dht::RouteOptions;

/// Key and block-type options used by all three data commands.
pub struct FilterOptions {
    key: Target<Option<Vec<u8>>>,
    raw: Target<i32>,
    block_type: Target<u32>,
}

impl FilterOptions {
    /// Register -k, -K and -t into the caller's option table.
    pub fn register(options: &mut Options<'static>) -> Self {
        let fields = Self {
            key: Target::new(None),
            raw: Target::new(0),
            block_type: Target::new(BlockType::TEST.0),
        };
        options.add(helpers::string(
            b'k',
            b"key",
            b"KEY",
            b"Query key; monitor first attempts Base32 before hashing",
            fields.key.clone(),
        ));
        options.add(helpers::flag(
            b'K',
            b"raw-key",
            b"Require -k to contain the printed Base32 key",
            fields.raw.clone(),
        ));
        options.add(helpers::uint(
            b't',
            b"type",
            b"TYPE",
            b"Block type, default TEST (8)",
            fields.block_type.clone(),
        ));
        fields
    }

    fn read(
        &self,
        remaining: &[Vec<u8>],
        policy: TextKey,
    ) -> Result<(Option<[u8; 64]>, u32), Cause> {
        if !remaining.is_empty() {
            return Err("unexpected positional DHT argument".into());
        }
        let key = self
            .key
            .take()?
            .map(|text| -> Result<_, Cause> {
                if text.contains(&0) {
                    return Err("query key contains NUL".into());
                }
                if self.raw.get()? != 0 {
                    key::parse(&text).ok_or_else(|| "invalid Base32 DHT key".into())
                } else {
                    Ok(match policy {
                        TextKey::Hash => gnunet_hash::hash512(&text),
                        TextKey::TryPrinted => {
                            key::parse(&text).unwrap_or_else(|| gnunet_hash::hash512(&text))
                        }
                    })
                }
            })
            .transpose()?;
        let block_type = match self.block_type.get()? {
            0 => BlockType::TEST.0,
            kind => kind,
        };
        Ok((key, block_type))
    }

    /// Select all three monitor notifications, optionally filtered by key.
    pub fn monitor(self, remaining: &[Vec<u8>]) -> Result<Monitor, Cause> {
        let (key, block_type) = self.read(remaining, TextKey::TryPrinted)?;
        Ok(Monitor {
            block_type,
            key,
            get: 1,
            put: 1,
            result: 1,
        })
    }
}

enum TextKey {
    Hash,
    TryPrinted,
}

/// Required key and routing options for a GET or PUT.
pub struct QueryOptions {
    filter: FilterOptions,
    replication: Target<u32>,
    record: Target<i32>,
    demultiplex: Target<i32>,
}

impl QueryOptions {
    /// Register the key, replication and routing options.
    pub fn register(options: &mut Options<'static>) -> Self {
        let fields = Self {
            filter: FilterOptions::register(options),
            replication: Target::new(5),
            record: Target::new(0),
            demultiplex: Target::new(0),
        };
        options.add(helpers::uint(
            b'r',
            b"replication",
            b"LEVEL",
            b"Requested replication, default 5",
            fields.replication.clone(),
        ));
        options.add(helpers::flag(
            b'R',
            b"record",
            b"Record the route",
            fields.record.clone(),
        ));
        options.add(helpers::flag(
            b'x',
            b"demultiplex",
            b"Demultiplex at every peer",
            fields.demultiplex.clone(),
        ));
        fields
    }

    /// Resolve the key and routing flags before constructing a DHT client.
    pub fn finish(self, remaining: &[Vec<u8>]) -> Result<Query, Cause> {
        let (key, block_type) = self.filter.read(remaining, TextKey::Hash)?;
        let mut route = RouteOptions::NONE;
        if self.demultiplex.get()? != 0 {
            route = route | RouteOptions::DEMULTIPLEX_EVERYWHERE;
        }
        if self.record.get()? != 0 {
            route = route | RouteOptions::RECORD_ROUTE;
        }
        Ok(Query {
            key: key.ok_or("-k/--key is required")?,
            block_type,
            replication: self.replication.get()?,
            route,
        })
    }
}

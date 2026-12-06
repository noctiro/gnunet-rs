//! Built-in BLOCK validation shared by local requests and routed messages.
use super::{
    Blocks, TypeCapability, ValidatedReply, Validity,
    network::{Filter, KeyedValidity, NetworkBlocks},
};
use gnunet_block::{
    BlockType, ReplyEvaluation, ReturnValue,
    bloom::BloomGroup,
    plugins::{Context, GroupSizing, Work},
};
use gnunet_types::Error;

/// Adapter to the existing real BLOCK plugins with caller-owned work memory.
pub struct BuiltinBlocks<'a, 'w> {
    /// Immutable configured registry, not a filesystem plugin loader.
    pub context: Context<'a>,
    /// Exact HELLO/PoW scratch and compilation profile.
    pub work: Work<'w>,
}
impl BuiltinBlocks<'_, '_> {
    // ANY itself has no concrete query validation. Check applicability only
    // for this installed concrete candidate, before invoking its reply codec.
    // NO is precise query rejection; never catch generic reply/crypto errors.
    fn candidate_query_applies(
        &self,
        requested: u32,
        key: &[u8; 64],
        xquery: &[u8],
        kind: u32,
    ) -> Result<bool, Error> {
        if requested != 0 {
            return Ok(true);
        }
        match self.context.check_query(BlockType(kind), key, xquery) {
            ReturnValue::Yes => Ok(true),
            ReturnValue::No => Ok(false),
            ReturnValue::SysErr => Err(Error::Unsupported),
        }
    }

    fn classify_reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
        group: Option<&mut BloomGroup<'_>>,
    ) -> Result<ReplyEvaluation, Error> {
        let input = candidate.input();
        let kind = candidate.kind();
        if !self.candidate_query_applies(
            requested,
            input.query,
            input.xquery.unwrap_or_default(),
            kind,
        )? {
            return Ok(ReplyEvaluation::Irrelevant);
        }
        if BlockType(kind) == BlockType::DHT_HELLO {
            if !self.context.has_type(BlockType::DHT_HELLO) {
                return Ok(ReplyEvaluation::Unsupported);
            }
            // HELLO filters by validated peer key, not the payload digest or
            // the routed query key. Signature and expiry were checked above
            // this boundary for the same operation time.
            return Ok(if group.is_some_and(|g| g.test_and_set(input.query)) {
                ReplyEvaluation::Duplicate
            } else {
                ReplyEvaluation::More
            });
        }
        let mut clock = || candidate.now();
        let result =
            self.context
                .check_reply(BlockType(kind), group, input, &mut self.work, &mut clock)?;
        Ok(if requested == 0 && result == ReplyEvaluation::Last {
            ReplyEvaluation::More
        } else {
            result
        })
    }
}
impl Blocks for BuiltinBlocks<'_, '_> {
    fn type_capability(&self, kind: u32) -> Result<TypeCapability, Error> {
        if kind == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(if self.context.has_type(BlockType(kind)) {
            TypeCapability::Installed
        } else {
            TypeCapability::Absent
        })
    }
    fn query(&mut self, kind: u32, key: &[u8; 64], xquery: &[u8]) -> Result<(), Error> {
        if kind == 0 {
            return if xquery.is_empty() {
                Ok(())
            } else {
                Err(Error::Unsupported)
            };
        }
        match self.context.check_query(BlockType(kind), key, xquery) {
            ReturnValue::Yes => Ok(()),
            ReturnValue::No => Err(Error::InvalidInput),
            ReturnValue::SysErr => Err(Error::Unsupported),
        }
    }
    fn validate(
        &mut self,
        kind: u32,
        key: &[u8; 64],
        payload: &[u8],
        now: u64,
    ) -> Result<Validity, Error> {
        let mut clock = || now;
        if BlockType(kind) == BlockType::DHT_HELLO {
            return match self
                .context
                .check_hello(payload, &mut self.work, &mut clock)
            {
                Ok(Some(actual)) if actual == *key => Ok(Validity::Valid),
                Ok(_) => Ok(Validity::Invalid),
                Err(Error::Unsupported) => Ok(Validity::Unsupported),
                Err(error) => Err(error),
            };
        }
        match self
            .context
            .check_block(BlockType(kind), payload, &mut self.work, &mut clock)?
        {
            ReturnValue::Yes => {}
            ReturnValue::No => return Ok(Validity::Invalid),
            ReturnValue::SysErr => return Ok(Validity::Unsupported),
        }
        let derived = self
            .context
            .get_key(BlockType(kind), payload, &mut self.work, &mut clock)?;
        Ok(match (derived.status, derived.key) {
            (ReturnValue::No, _) => Validity::Valid,
            (ReturnValue::Yes, Some(actual)) if actual == *key => Validity::Valid,
            (ReturnValue::Yes, Some(_)) => Validity::Invalid,
            _ => Validity::Unsupported,
        })
    }
    fn reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
    ) -> Result<ReplyEvaluation, Error> {
        self.classify_reply(requested, candidate, None)
    }
}

impl NetworkBlocks for BuiltinBlocks<'_, '_> {
    fn validate_derived(
        &mut self,
        kind: u32,
        payload: &[u8],
        fallback: Option<&[u8; 64]>,
        now: u64,
    ) -> Result<KeyedValidity, Error> {
        let kind = BlockType(kind);
        let mut clock = || now;
        if kind == BlockType::DHT_HELLO {
            return Ok(self
                .context
                .check_hello(payload, &mut self.work, &mut clock)?
                .map_or(KeyedValidity::Invalid, KeyedValidity::Valid));
        }
        let result = self
            .context
            .get_key(kind, payload, &mut self.work, &mut clock)?;
        let key = match result.status {
            ReturnValue::Yes => result.key.ok_or(Error::Authentication)?,
            ReturnValue::No => match fallback {
                Some(key) => *key,
                None => return Ok(KeyedValidity::Invalid),
            },
            ReturnValue::SysErr => return Err(Error::Unsupported),
        };
        Ok(
            match self
                .context
                .check_block(kind, payload, &mut self.work, &mut clock)?
            {
                ReturnValue::Yes => KeyedValidity::Valid(key),
                ReturnValue::No => KeyedValidity::Invalid,
                ReturnValue::SysErr => KeyedValidity::Unsupported,
            },
        )
    }
    fn filter(
        &mut self,
        kind: u32,
        raw: Option<&[u8]>,
        storage_bytes: usize,
        nonce: u32,
    ) -> Result<Filter, Error> {
        let size = u32::try_from(storage_bytes).map_err(|_| Error::Capacity)?;
        let group = self.context.create_owned_group(
            BlockType(kind),
            GroupSizing::FilterBytes(size),
            raw,
            nonce,
        )?;
        Ok(Filter::from_owned_group(group))
    }
    fn filtered_reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
        filter: &mut Filter,
    ) -> Result<ReplyEvaluation, Error> {
        match self.classify_reply(requested, candidate, filter.bloom().as_mut())? {
            // A real installed handler's unsupported operation is not absence.
            ReplyEvaluation::Unsupported => Err(Error::Unsupported),
            other => Ok(other),
        }
    }
}

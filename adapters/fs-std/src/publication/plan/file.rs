//! Streaming file preparation and root-bound verification of every planned node.
use super::{Artifact, Error, Limits, Payload, Plan, Position, Put, positions::Positions};
use crate::{BlockSink, BlockSource, Buffers, Control, Insert, Progress, ReadFile, Repository};
use gnunet_fs::{
    Content,
    content::{EncodedNode, Layout, NodeRef},
};
use gnunet_wire::official::{datastore::MAX_VALUE_BYTES, fs::BlockType};
use std::{
    fs::File,
    io::{self, Seek},
    mem::size_of,
};
fn count(layout: Layout) -> Result<usize, Error> {
    let total = (0..layout.levels()).try_fold(0u64, |total, level| {
        total
            .checked_add(layout.node_count(level)?)
            .ok_or(gnunet_types::Error::Overflow)
    })?;
    usize::try_from(total).map_err(|_| Error::Limit)
}
fn preflight(layout: Layout, limits: Limits) -> Result<usize, Error> {
    let n = count(layout)?;
    if n > limits.max_puts
        || layout.size() > limits.file.max_file_bytes
        || layout.encoded_tree_bytes() > limits.file.max_encoded_bytes
        || layout.encoded_tree_bytes() > limits.max_stored_bytes
        || size_of::<Plan>()
            .checked_add(n.checked_mul(size_of::<Put>()).ok_or(Error::Limit)?)
            .is_none_or(|n| n > limits.max_plan_bytes)
    {
        return Err(Error::Limit);
    }
    for level in 0..layout.levels() {
        let bytes = layout.node(level, 0)?.encoded_bytes();
        if bytes > limits.max_payload_bytes || bytes > MAX_VALUE_BYTES {
            return Err(Error::Limit);
        }
    }
    Ok(n)
}
/// Check theoretical file geometry and local budgets before creating a task
/// directory or reading source bytes. This is not processed or verified credit.
pub fn file_budget(size: u64, limits: Limits) -> Result<(usize, u128), Error> {
    let layout = Layout::new(size);
    preflight(layout, limits).map(|count| (count, layout.encoded_tree_bytes()))
}
pub(super) struct Sink<'a> {
    pub(super) repo: &'a mut Repository,
    pub(super) rows: Vec<Put>,
}
impl BlockSink for Sink<'_> {
    fn insert_block(&mut self, encoded: EncodedNode<'_>) -> crate::Result<Insert> {
        let (put, insert) = stage_block(self.repo, encoded)?;
        self.rows.push(put);
        Ok(insert)
    }
}

/// Stage an encoder-owned block under the query of these exact bytes.
pub(super) fn stage_block(
    repo: &mut Repository,
    encoded: EncodedNode<'_>,
) -> crate::Result<(Put, Insert)> {
    let node = encoded.node();
    let block = encoded.block();
    let key = block.key().query;
    let insert = repo.insert_block(encoded)?;
    Ok((
        Put {
            kind: full_kind(node.level()),
            key,
            payload: Payload {
                hash: key,
                bytes: block.bytes().len(),
            },
            position: Some(Position::from_node(node)),
        },
        insert,
    ))
}
/// Prepare every real full D/I block without collecting the file plaintext or
/// ciphertext. Original source FD stamps and exact EOF must remain consistent.
/// Native publication is not performed; useful immutable objects may survive failure.
pub fn prepare_file(
    repo: &mut Repository,
    input: &mut File,
    buffers: &mut Buffers,
    limits: Limits,
    control: impl FnMut(Progress) -> Control,
) -> Result<Plan, Error> {
    let original = crate::input::file_info(input)?;
    let nodes = preflight(Layout::new(original.bytes), limits)?;
    input.rewind()?;
    let mut rows = Vec::new();
    rows.try_reserve_exact(nodes).map_err(|_| Error::Limit)?;
    let mut sink = Sink { repo, rows };
    let published = buffers.publish(input, original.bytes, &mut sink, limits.file, control)?;
    if crate::input::file_info(input)? != original {
        return Err(crate::Error::SourceChanged.into());
    }
    let plan = Plan {
        artifact: Artifact::File(published.content),
        puts: sink.rows,
    };
    plan.validate(limits)?;
    Ok(plan)
}
fn positions(puts: &[Put], content: Content, limits: Limits) -> Result<Positions, Error> {
    preflight(Layout::new(content.size), limits)?;
    Positions::check(puts, content, |put, node| {
        put.kind == full_kind(node.level())
            && put.payload.bytes == node.encoded_bytes()
            && put.payload.hash == put.key
    })
}
fn full_kind(level: u8) -> u32 {
    if level == 0 {
        BlockType::DBLOCK.value()
    } else {
        BlockType::IBLOCK.value()
    }
}
pub(super) fn validate(plan: &Plan, content: Content, limits: Limits) -> Result<(), Error> {
    validate_puts(&plan.puts, content, limits)
}
struct Source<'a> {
    repo: &'a mut Repository,
    puts: &'a [Put],
    positions: Positions,
    seen: Vec<bool>,
    failure: Option<Error>,
}
impl BlockSource for Source<'_> {
    fn read_block(&mut self, request: NodeRef, output: &mut [u8]) -> crate::Result<usize> {
        let Some(index) = self.positions.get(request.node()) else {
            self.failure = Some(Error::Binding);
            return Err(crate::Error::Corrupt);
        };
        let put = self.puts.get(index).ok_or(crate::Error::Corrupt)?;
        if put.key != request.key().query
            || put.payload.hash != put.key
            || put.payload.bytes != request.node().encoded_bytes()
        {
            self.failure = Some(Error::Binding);
            return Err(crate::Error::Corrupt);
        }
        let length = self.repo.read_payload(&put.payload.hash, output)?;
        if length != put.payload.bytes {
            self.failure = Some(Error::Binding);
            return Err(crate::Error::Corrupt);
        }
        *self.seen.get_mut(index).ok_or(crate::Error::Corrupt)? = true;
        Ok(length)
    }
}
pub(super) fn verify(
    plan: &Plan,
    content: Content,
    repo: &mut Repository,
    buffers: &mut Buffers,
    limits: Limits,
    control: &mut impl FnMut(Progress) -> Control,
) -> Result<ReadFile, Error> {
    verify_puts(&plan.puts, content, repo, buffers, limits, control)
}
pub(super) fn validate_puts(puts: &[Put], content: Content, limits: Limits) -> Result<(), Error> {
    positions(puts, content, limits).map(|_| ())
}
pub(super) fn verify_puts(
    puts: &[Put],
    content: Content,
    repo: &mut Repository,
    buffers: &mut Buffers,
    limits: Limits,
    control: &mut impl FnMut(Progress) -> Control,
) -> Result<ReadFile, Error> {
    let positions = positions(puts, content, limits)?;
    let mut seen = Vec::new();
    seen.try_reserve_exact(puts.len())
        .map_err(|_| Error::Limit)?;
    seen.resize(puts.len(), false);
    let mut source = Source {
        repo,
        puts,
        positions,
        seen,
        failure: None,
    };
    let read = buffers.copy_to(&mut source, content, &mut io::sink(), limits.file, control);
    if let Some(error) = source.failure {
        return Err(error);
    }
    let read = read?;
    if source.seen.iter().any(|seen| !*seen) {
        return Err(Error::Binding);
    }
    Ok(read)
}

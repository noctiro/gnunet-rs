//! Allocation-free official regex state block construction.
use crate::{Hash, MAX_BLOCK_BYTES};
use gnunet_types::Error;

const FIELD_BYTES: usize = size_of::<u16>();
const HEADER_BYTES: usize = 4 * FIELD_BYTES;
const EDGE_BYTES: usize = 2 * FIELD_BYTES;
const HASH_BYTES: usize = size_of::<Hash>();

/// One raw official edge token and its exact destination proof key.
#[derive(Clone, Copy, Debug)]
pub struct BlockEdge<'a> {
    /// Destination state's SHA-512 key.
    pub destination: Hash,
    /// Original non-NUL token bytes. No synthetic terminator is encoded.
    pub label: &'a [u8],
}
/// Stable borrowed indexed edges, allowing noalloc caller-owned arrays.
pub trait EdgeSource {
    /// Original edge count; must remain fixed throughout a call.
    fn len(&self) -> usize;
    /// Exact edge at index; must remain fixed throughout a call.
    fn edge(&self, index: usize) -> Option<BlockEdge<'_>>;
    /// Whether this source contains no edges.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
impl EdgeSource for [BlockEdge<'_>] {
    fn len(&self) -> usize {
        <[BlockEdge<'_>]>::len(self)
    }
    fn edge(&self, index: usize) -> Option<BlockEdge<'_>> {
        self.get(index).copied()
    }
}
fn get(edges: &(impl EdgeSource + ?Sized), index: usize) -> Result<BlockEdge<'_>, Error> {
    edges.edge(index).ok_or(Error::InvalidInput)
}
fn is_new_destination(
    edges: &(impl EdgeSource + ?Sized),
    before: usize,
    key: &Hash,
) -> Result<bool, Error> {
    for i in 0..before {
        if &get(edges, i)?.destination == key {
            return Ok(false);
        }
    }
    Ok(true)
}

struct StateLayout {
    bytes: usize,
    edges: usize,
    destinations: usize,
}

fn state_layout(proof: &[u8], edges: &(impl EdgeSource + ?Sized)) -> Result<StateLayout, Error> {
    let edge_count = edges.len();
    u16::try_from(proof.len()).map_err(|_| Error::TooLarge)?;
    u16::try_from(edge_count).map_err(|_| Error::TooLarge)?;
    if proof.contains(&0) {
        return Err(Error::InvalidInput);
    }
    let mut bytes = HEADER_BYTES
        .checked_add(proof.len())
        .ok_or(Error::Overflow)?;
    let minimum = edge_count
        .checked_mul(EDGE_BYTES)
        .and_then(|n| n.checked_add(bytes))
        .ok_or(Error::Overflow)?;
    if minimum >= MAX_BLOCK_BYTES {
        return Err(Error::TooLarge);
    }
    let mut destinations = 0;
    for i in 0..edge_count {
        let edge = get(edges, i)?;
        if edge.label.contains(&0) {
            return Err(Error::InvalidInput);
        }
        u16::try_from(edge.label.len()).map_err(|_| Error::TooLarge)?;
        bytes = bytes
            .checked_add(EDGE_BYTES)
            .and_then(|n| n.checked_add(edge.label.len()))
            .ok_or(Error::Overflow)?;
        if is_new_destination(edges, i, &edge.destination)? {
            destinations += 1;
            bytes = bytes.checked_add(HASH_BYTES).ok_or(Error::Overflow)?;
        }
        if bytes >= MAX_BLOCK_BYTES {
            return Err(Error::TooLarge);
        }
    }
    Ok(StateLayout {
        bytes,
        edges: edge_count,
        destinations,
    })
}

/// Measure one official deduplicated destination table, EdgeInfo table, proof
/// and token bytes. Limits and invalid input are checked before any output changes.
pub fn state_block_len(proof: &[u8], edges: &(impl EdgeSource + ?Sized)) -> Result<usize, Error> {
    Ok(state_layout(proof, edges)?.bytes)
}
/// Encode exactly the official network byte layout, including destination
/// deduplication in original edge order. This is pure construction, not a PUT.
/// EdgeSource must obey its stable indexed contract; normal validation/capacity
/// refusal leaves output unchanged.
pub fn encode_state(
    proof: &[u8],
    accepting: bool,
    edges: &(impl EdgeSource + ?Sized),
    output: &mut [u8],
) -> Result<usize, Error> {
    let layout = state_layout(proof, edges)?;
    let output = output.get_mut(..layout.bytes).ok_or(Error::Capacity)?;
    let (header, body) = output.split_at_mut(HEADER_BYTES);
    let (destinations, body) = body.split_at_mut(layout.destinations * HASH_BYTES);
    let (rows, data) = body.split_at_mut(layout.edges * EDGE_BYTES);
    let (proof_output, mut tokens) = data.split_at_mut(proof.len());
    let (fields, _) = header.as_chunks_mut::<FIELD_BYTES>();
    for (field, value) in fields.iter_mut().zip([
        proof.len() as u16,
        u16::from(accepting),
        layout.edges as u16,
        layout.destinations as u16,
    ]) {
        field.copy_from_slice(&value.to_be_bytes());
    }
    proof_output.copy_from_slice(proof);

    let (destinations, _) = destinations.as_chunks_mut::<HASH_BYTES>();
    let (rows, _) = rows.as_chunks_mut::<EDGE_BYTES>();
    let mut destination_count = 0;
    for (i, row) in rows.iter_mut().enumerate() {
        let edge = get(edges, i)?;
        let (written, remaining) = destinations.split_at_mut(destination_count);
        let index = match written.iter().position(|key| *key == edge.destination) {
            Some(index) => index,
            None => {
                let key = remaining.first_mut().ok_or(Error::Malformed)?;
                *key = edge.destination;
                let index = destination_count;
                destination_count += 1;
                index
            }
        };
        row[..FIELD_BYTES].copy_from_slice(&(index as u16).to_be_bytes());
        row[FIELD_BYTES..].copy_from_slice(&(edge.label.len() as u16).to_be_bytes());
        let (token, remaining) = tokens
            .split_at_mut_checked(edge.label.len())
            .ok_or(Error::Malformed)?;
        token.copy_from_slice(edge.label);
        tokens = remaining;
    }
    Ok(layout.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_uses_first_destination_order_and_preserves_unwritten_bytes() -> Result<(), Error> {
        let edges = [
            BlockEdge {
                destination: [7; 64],
                label: b"x",
            },
            BlockEdge {
                destination: [4; 64],
                label: b"",
            },
            BlockEdge {
                destination: [7; 64],
                label: b"ab",
            },
            BlockEdge {
                destination: [4; 64],
                label: b"z",
            },
        ];
        let mut output = [4; 160];
        let size = state_block_len(b"p", &edges[..])?;
        assert_eq!(size, 157);
        assert_eq!(
            encode_state(b"p", true, &edges[..], &mut output[..size - 1]),
            Err(Error::Capacity)
        );
        assert_eq!(
            encode_state(b"p\0", true, &edges[..], &mut output),
            Err(Error::InvalidInput)
        );
        assert_eq!(output, [4; 160]);

        assert_eq!(encode_state(b"p", true, &edges[..], &mut output)?, size);
        assert_eq!(&output[..8], &[0, 1, 0, 1, 0, 4, 0, 2]);
        assert_eq!(&output[8..72], &[7; 64]);
        assert_eq!(&output[72..136], &[4; 64]);
        assert_eq!(
            &output[136..152],
            &[0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 2, 0, 1, 0, 1]
        );
        assert_eq!(&output[152..], b"pxabz\x04\x04\x04");
        Ok(())
    }
}

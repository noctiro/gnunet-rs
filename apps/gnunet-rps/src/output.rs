//! RPS stdout records, including the distinct empty view and stream responses.
use crate::run::Failure;
use gnunet_program_host::runtime::StdoutRecord;
use gnunet_rps_client_host::Peer;

const ROW_BYTES: usize = 53;

pub(super) fn admit_samples(output: &mut StdoutRecord, peers: &[Peer]) -> Result<(), Failure> {
    let length = peers
        .len()
        .checked_mul(ROW_BYTES)
        .ok_or("RPS sample stdout size overflow")?;
    let (rows, _) = output.reserve(length)?.as_chunks_mut::<ROW_BYTES>();
    for (row, peer) in rows.iter_mut().zip(peers) {
        encode_peer(row, peer)?;
    }
    Ok(())
}

pub(super) fn admit_record(
    output: &mut StdoutRecord,
    peers: &[Peer],
    biased: bool,
) -> Result<(), Failure> {
    if !peers.is_empty() {
        return admit_samples(output, peers);
    }
    let text: &[u8] = if biased {
        b"No peer was returned\n"
    } else {
        b"Empty view\n"
    };
    output.reserve(text.len())?.copy_from_slice(text);
    Ok(())
}

pub(super) fn admit_seed(output: &mut StdoutRecord, peer: &Peer) -> Result<(), Failure> {
    const PREFIX: &[u8] = b"Seed submitted: ";
    let (prefix, row) = output
        .reserve(PREFIX.len() + ROW_BYTES)?
        .split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    encode_peer(row, peer)
}

fn encode_peer(row: &mut [u8], peer: &Peer) -> Result<(), Failure> {
    gnunet_types::base32::encode(peer, &mut row[..ROW_BYTES - 1])?;
    row[ROW_BYTES - 1] = b'\n';
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_row_ends_with_the_padded_digit_and_one_newline() -> Result<(), Failure> {
        let mut row = [0; ROW_BYTES];
        encode_peer(&mut row, &[0xff; 32])?;
        assert_eq!(row[..51], [b'Z'; 51]);
        assert_eq!(&row[51..], b"G\n");
        Ok(())
    }
}

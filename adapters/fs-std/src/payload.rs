//! Stored payload accounting from canonical FS block geometry.
use gnunet_fs::{
    content::{Layout, TAG_BYTES},
    service::OnDemand,
};
use gnunet_types::Error as ProtocolError;

/// Exact actual payload total shared by reservations and composite budgets.
/// Indexed data leaves are 72-byte type6 descriptors; index nodes remain full.
pub(crate) fn payload_bytes_wide(layout: Layout, indexed: bool) -> Result<u128, ProtocolError> {
    if indexed {
        let direct =
            u128::from(layout.size()) + u128::from(layout.leaf_count()) * TAG_BYTES as u128;
        layout
            .encoded_tree_bytes()
            .checked_sub(direct)
            .and_then(|n| n.checked_add(u128::from(layout.leaf_count()) * OnDemand::BYTES as u128))
            .ok_or(ProtocolError::Overflow)
    } else {
        Ok(layout.encoded_tree_bytes())
    }
}

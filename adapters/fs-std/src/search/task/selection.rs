//! Stable download selections from live or reauthenticated search results.
use super::Cause;
use crate::{
    network::FetchTarget,
    search::{MetadataItem, QueryInfo, ResultRecord},
};
use gnunet_crypto::Hash512State;
use gnunet_fs::{Content, Location, ublock::Kind};
use gnunet_types::Error as ProtocolError;
use std::sync::Arc;

#[derive(Clone, Copy)]
enum Scope<'a> {
    Keyword,
    Namespace { key: &'a [u8; 32], label: &'a [u8] },
}

/// A visible, downloadable result of one durable search. The result has passed
/// the same authentication and aggregation in live execution or journal replay.
pub struct DownloadOffer<'a> {
    search: [u8; 32],
    record: &'a ResultRecord,
    scope: Scope<'a>,
    target: FetchTarget,
}

/// The stable identity of one result in its original search, independent of
/// runtime indices and metadata enrichment. Use it to recover a linked child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DownloadKey {
    pub(super) search: [u8; 32],
    pub(super) result: [u8; 64],
}

/// An owned selection from one durable search. A caller can keep it after the
/// current run suspends; it contains no process-local result index or connection.
#[must_use = "use the selection to create a download associated with its search task"]
pub struct DownloadSelection {
    key: DownloadKey,
    pub(super) target: FetchTarget,
    pub(super) metadata: Arc<[MetadataItem]>,
}

impl DownloadOffer<'_> {
    /// Capture the original transfer target and the result's bounded metadata.
    /// The download verifies any inline candidate against the selected CHK.
    /// This operation does not change either task or reserve a download slot.
    pub fn select(&self) -> Result<DownloadSelection, Cause> {
        let source = self.record.metadata();
        let mut metadata = Vec::new();
        metadata
            .try_reserve_exact(source.len())
            .map_err(|_| ProtocolError::Capacity)?;
        for item in source {
            metadata.push(MetadataItem::from_item(item.item())?);
        }
        Ok(DownloadSelection {
            key: self.key(),
            target: self.target,
            metadata: metadata.into(),
        })
    }

    /// Identify this result without copying its metadata or transfer inputs.
    #[must_use]
    pub fn key(&self) -> DownloadKey {
        let mut hash = Hash512State::new();
        hash.update(b"GNUnet Rust durable FS search result v1\0");
        hash.update(&self.search);
        match self.scope {
            Scope::Keyword => hash.update(&[0]),
            Scope::Namespace { key, label } => {
                hash.update(&[1]);
                hash.update(key);
                hash.update(&(label.len() as u64).to_be_bytes());
                hash.update(label);
            }
        }
        hash.update(self.record.raw_uri());
        DownloadKey {
            search: self.search,
            result: hash.finish(),
        }
    }
}

impl DownloadSelection {
    /// Identify this result when returning to an existing association.
    #[must_use]
    pub const fn key(&self) -> DownloadKey {
        self.key
    }

    /// Exact content identity and file size selected from the search.
    #[must_use]
    pub const fn content(&self) -> Content {
        self.target.content()
    }

    /// Selected signed location, when the result carried one.
    #[must_use]
    pub const fn location(&self) -> Option<Location> {
        self.target.location()
    }
}

pub(super) fn offer<'a>(
    search: [u8; 32],
    record: &'a ResultRecord,
    query: Option<&QueryInfo<'a>>,
) -> Option<DownloadOffer<'a>> {
    if !record.visible() {
        return None;
    }
    let target = record.transfer_target()?;
    let scope = match (record.source_namespace_query(), query) {
        (None, None) => Scope::Keyword,
        (Some(_), Some(query)) if query.kind == Kind::Namespace => Scope::Namespace {
            key: query.namespace,
            label: query.label,
        },
        _ => return None,
    };
    Some(DownloadOffer {
        search,
        record,
        scope,
        target,
    })
}

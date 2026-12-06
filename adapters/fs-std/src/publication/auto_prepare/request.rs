//! Admission for local publication before the worker opens the input or writes a task.
use super::{Failure, Limits, RootMetadata, extraction_limits, plan};
use crate::{
    extraction::{self, MetadataSettings},
    network::BlockOptions,
};
use gnunet_fs::{Content, Keyword, Location};
use plan::tree::Observer;
use std::collections::HashSet;

/// Publication-specific preparation policy and shared extraction selection.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Keep regular files on their original indexed source.
    pub indexed: bool,
    /// Exact shared metadata, automatic terms and extraction bounds.
    pub metadata: extraction::Policy,
    /// Maximum actual keyword tasks retained by this publication group.
    pub max_keyword_tasks: usize,
    /// Whole publication task/WAL/metadata budget, excluding payload files.
    pub max_group_plan_bytes: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            indexed: true,
            metadata: extraction::Policy::default(),
            max_keyword_tasks: 256,
            max_group_plan_bytes: 64 * 1024 * 1024,
        }
    }
}
impl Policy {
    pub(crate) fn validate(self, limits: Limits) -> Result<(), Failure> {
        self.metadata.validate(extraction_limits(limits.plan))?;
        if !(1..=4096).contains(&self.max_keyword_tasks)
            || !(4096..=512 * 1024 * 1024).contains(&self.max_group_plan_bytes)
        {
            return Err(Failure::Policy);
        }
        Ok(())
    }
}
/// An ordered list of explicit publication labels. Each occurrence retains its
/// mandatory-search marker and receives one DATASTORE PUT.
#[derive(Default)]
pub struct RootKeywords(Vec<(Vec<u8>, bool)>);

impl RootKeywords {
    /// Append one literal label admitted by the default publication bounds.
    pub fn push(&mut self, label: &[u8], mandatory: bool) -> Result<(), gnunet_types::Error> {
        use gnunet_types::Error;
        let limits = Limits::default().plan;
        if self.0.len() >= limits.ublock.uri.max_keywords
            || self.0.len() >= limits.max_puts
            || label.len()
                > limits
                    .ublock
                    .max_label_bytes
                    .min(limits.ublock.uri.max_keyword_bytes)
        {
            return Err(Error::Capacity);
        }
        if label.is_empty() {
            return Err(Error::InvalidInput);
        }
        Keyword::new(label, mandatory)?;
        self.0.try_reserve(1).map_err(|_| Error::Capacity)?;
        let mut term = Vec::new();
        term.try_reserve_exact(label.len())
            .map_err(|_| Error::Capacity)?;
        term.extend_from_slice(label);
        self.0.push((term, mandatory));
        Ok(())
    }

    /// Whether the caller supplied no explicit labels.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow ordered explicit terms, also used by standalone URI publication.
    pub fn terms(&self) -> Result<Vec<Keyword<'_>>, gnunet_types::Error> {
        self.with_automatic(&[])
    }

    /// Merge optional automatic terms by decoded label. Preserve the order and
    /// mandatory marker of every explicit term and append unmatched automatic ones.
    pub fn with_automatic<'a>(
        &'a self,
        automatic: &'a [Vec<u8>],
    ) -> Result<Vec<Keyword<'a>>, gnunet_types::Error> {
        use gnunet_types::Error;
        let mut terms = Vec::new();
        let capacity = self
            .0
            .len()
            .checked_add(automatic.len())
            .ok_or(Error::Capacity)?;
        terms
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Capacity)?;
        for (label, mandatory) in &self.0 {
            terms.push(Keyword::new(label, *mandatory)?);
        }
        let mut explicit_labels = HashSet::new();
        if !automatic.is_empty() && !self.0.is_empty() {
            explicit_labels
                .try_reserve(self.0.len())
                .map_err(|_| Error::Capacity)?;
            explicit_labels.extend(self.0.iter().map(|(label, _)| label.as_slice()));
        }
        for term in automatic {
            if !explicit_labels.contains(term.as_slice()) {
                terms.push(Keyword::new(term, false)?);
            }
        }
        Ok(terms)
    }

    pub(super) fn retained_bytes(&self) -> Option<usize> {
        let descriptors = self
            .0
            .capacity()
            .checked_mul(std::mem::size_of::<(Vec<u8>, bool)>())?;
        self.0.iter().try_fold(descriptors, |total, (label, _)| {
            total.checked_add(label.capacity())
        })
    }
}

/// Owned metadata selection and explicit labels for the published root only.
pub struct Annotations<'a> {
    /// Metadata extraction policy and manual annotations.
    pub metadata: MetadataSettings,
    /// Explicit root labels, independent of automatic extraction.
    pub root_keywords: &'a RootKeywords,
    /// Optional actual scan, extraction and plaintext encoding information.
    pub observer: Observer<'a>,
    /// Whether to return the root wire bytes for a separate publication.
    pub root_metadata: RootMetadata,
}

impl Annotations<'_> {
    /// Select extraction and manual metadata without an observer or explicit labels.
    pub fn metadata_only(metadata: MetadataSettings) -> Self {
        static NO_LABELS: RootKeywords = RootKeywords(Vec::new());
        Self {
            metadata,
            root_keywords: &NO_LABELS,
            observer: None,
            root_metadata: RootMetadata::ArtifactOnly,
        }
    }
}

/// Placement advertised for a prepared object and its directory member record.
#[derive(Default)]
pub enum Placement<'a> {
    /// Advertise only the object's content URI.
    #[default]
    Content,
    /// Ask the signer once per object and fall back to CHK if it supplies no LOC.
    /// This mode requires zero anonymity.
    Signed(&'a mut dyn FnMut(Content) -> Result<Option<Location>, plan::Error>),
}

/// A checked local publication policy with the original annotations and ports.
pub struct Request<'a> {
    pub(super) blocks: BlockOptions,
    pub(super) limits: Limits,
    pub(super) policy: Policy,
    pub(super) annotations: Annotations<'a>,
    pub(super) placement: Placement<'a>,
    pub(super) settings_bytes: usize,
}

impl<'a> Request<'a> {
    /// Check placement, publication limits and the retained annotation budget
    /// before opening a source or creating any task or metadata files.
    pub fn new(
        blocks: BlockOptions,
        limits: Limits,
        mut policy: Policy,
        annotations: Annotations<'a>,
        placement: Placement<'a>,
    ) -> Result<Self, Failure> {
        if matches!(placement, Placement::Signed(_)) && blocks.anonymity != 0 {
            return Err(Failure::Policy);
        }
        policy.metadata.extract &= annotations.metadata.automatic_keywords_enabled();
        policy.validate(limits)?;
        let settings_bytes = annotations
            .metadata
            .retained_bytes()?
            .checked_add(
                annotations
                    .root_keywords
                    .retained_bytes()
                    .ok_or(Failure::Policy)?,
            )
            .filter(|bytes| *bytes <= policy.max_group_plan_bytes)
            .ok_or(Failure::Policy)?;
        Ok(Self {
            blocks,
            limits,
            policy,
            annotations,
            placement,
            settings_bytes,
        })
    }
}

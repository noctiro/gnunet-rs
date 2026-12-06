//! Bind the trimmed metadata to the descriptors subsequently used by the encoder.
use super::{Limits, Policy, extraction_limits, plan};
use crate::{
    Control, Progress,
    extraction::{self, Context, ExtractedObject, InspectionInput, MetadataSettings},
    input_tree::{Kind, Selected, Stamp, stamp},
    publication::plan::tree::{
        Event, MetadataSite, MetadataStorage, MetadataUpdate, Observer, SourceScan,
    },
    tree::MetadataBody,
};
use std::{collections::VecDeque, fs::File, mem::size_of, path::Path};

/// Both scans walk in the same descriptor-relative preorder. Consume every
/// entry exactly once; a child directory additionally lends its metadata to
/// the member record in its parent before its own header consumes the entry.
pub(super) struct Selection<'a, C> {
    entries: VecDeque<(ExtractedObject, Stamp)>,
    context: &'a Context<C>,
}

pub(super) enum Record {
    Member(Vec<u8>),
    Object(ExtractedObject),
}

impl Record {
    fn into_wire(self) -> Vec<u8> {
        match self {
            Self::Member(wire) => wire,
            Self::Object(object) => object.metadata,
        }
    }
}

impl<'a, C: FnMut(Progress) -> Control> Selection<'a, C> {
    pub(super) fn scan(
        source: &Selected,
        limits: Limits,
        policy: Policy,
        settings: MetadataSettings,
        context: &'a Context<C>,
        observer: &mut Observer<'_>,
    ) -> Result<Self, extraction::Error> {
        let mut entries = VecDeque::new();
        let mut scan = extraction_limits(limits.plan);
        if source.stamp().kind == Kind::Directory {
            scan.max_file_bytes = scan.max_file_bytes.min(scan.max_source_bytes);
        } else {
            scan.max_source_bytes = scan.max_file_bytes;
        }
        let mut metadata = policy.metadata;
        metadata.max_retained_bytes = metadata
            .max_retained_bytes
            .min(context.budget.borrow().limit);
        extraction::inspect_trimmed_bound(
            InspectionInput::Selected(source),
            scan,
            metadata,
            settings,
            |p| context.report(p),
            |object, stamp| {
                let heap = object.heap_bytes()?;
                let before = entries.capacity();
                entries
                    .try_reserve(1)
                    .map_err(|_| extraction::Error::Limit)?;
                let slots = (entries.capacity() - before)
                    .checked_mul(size_of::<(ExtractedObject, Stamp)>())
                    .ok_or(extraction::Error::Limit)?;
                context
                    .budget
                    .borrow_mut()
                    .add(heap.checked_add(slots).ok_or(extraction::Error::Limit)?)?;
                entries.push_back((object, stamp));
                Ok(())
            },
            |event| {
                if let extraction::InspectionEvent::Scanning {
                    relative,
                    directory,
                } = event
                    && let Some(observer) = observer.as_mut()
                    && observer(Event::Scanning {
                        relative,
                        directory,
                    }) == Control::Cancel
                {
                    return Err(extraction::Error::Cancelled);
                }
                Ok(())
            },
        )
        .map_err(|error| error.cause)?;
        Ok(Self { entries, context })
    }

    pub(super) fn take(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        max_bytes: usize,
    ) -> Result<Record, extraction::Error> {
        self.context.check()?;
        let (object, original) = self
            .entries
            .front()
            .ok_or(extraction::Error::SourceChanged)?;
        if object.relative != relative
            || object.directory != site.is_directory()
            || stamp(source)? != *original
        {
            return Err(extraction::Error::SourceChanged);
        }
        if object.metadata.len() > max_bytes {
            return Err(extraction::Error::Limit);
        }
        if matches!(site, MetadataSite::DirectoryMember) {
            return Ok(Record::Member(extraction::copy(&object.metadata)?));
        }
        let (object, _) = self.entries.pop_front().ok_or(extraction::Error::Binding)?;
        let heap = object.heap_bytes()?;
        self.context.budget.borrow_mut().replace(heap, 0)?;
        Ok(Record::Object(object))
    }

    pub(super) fn complete(&mut self) -> Result<(), extraction::Error> {
        if !self.entries.is_empty() {
            return Err(extraction::Error::SourceChanged);
        }
        self.context.budget.borrow_mut().replace(
            self.entries.capacity() * size_of::<(ExtractedObject, Stamp)>(),
            0,
        )?;
        self.entries = VecDeque::new();
        Ok(())
    }
}

impl<C: FnMut(Progress) -> Control> MetadataStorage for Selection<'_, C> {
    fn source_scan(&self, limits: plan::Limits) -> Result<Option<SourceScan>, plan::Error> {
        SourceScan::from_preorder(
            self.entries
                .iter()
                .map(|(object, stamp)| (object.relative.as_path(), *stamp)),
            limits,
            || Ok(self.context.check()?),
        )
        .map(Some)
    }

    fn prepare_metadata(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        _: &[u8],
        max_bytes: usize,
    ) -> Result<MetadataUpdate, plan::Error> {
        Ok(MetadataUpdate::Replace(MetadataBody::local(
            self.take(source, relative, site, max_bytes)?.into_wire(),
        )))
    }
}

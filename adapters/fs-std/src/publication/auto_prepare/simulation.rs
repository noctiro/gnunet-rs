//! CHK measurement through ordinary file/tree encoding without a storage owner.
use super::{Failure, Limits, Policy, selection::Selection};
use crate::{
    Buffers, Control, Progress,
    extraction::{Budget, Context, MetadataSettings},
    input_tree::{InputDir, Kind, Selected},
    publication::plan::{
        self,
        tree::{Event, MeasuredObject, MetadataSite, Observer, emit, root_file_progress},
    },
};
use std::{
    cell::{Cell, RefCell},
    io::Seek,
    path::Path,
};

/// Compute exact CHK values with ordinary selected publication metadata. Work
/// is bounded and cancellable. This operation owns no repository or service.
pub fn simulate(
    input: &Path,
    buffers: &mut Buffers,
    limits: Limits,
    mut policy: Policy,
    metadata: MetadataSettings,
    mut observer: Observer<'_>,
    control: impl FnMut(Progress) -> Control,
) -> Result<Vec<MeasuredObject>, Failure> {
    policy.metadata.extract &= metadata.automatic_keywords_enabled();
    policy.validate(limits)?;
    let settings_bytes = metadata.retained_bytes()?;
    let plan_limits = plan::Limits {
        max_plan_bytes: limits
            .plan
            .max_plan_bytes
            .min(policy.max_group_plan_bytes)
            .checked_sub(settings_bytes)
            .ok_or(Failure::Policy)?,
        ..limits.plan
    };
    let context = Context {
        control: RefCell::new(control),
        progress: Cell::new(Progress::default()),
        budget: RefCell::new(Budget {
            used: settings_bytes,
            limit: policy.max_group_plan_bytes,
        }),
    };
    context.check()?;
    let mut source = Selected::open(input)?;
    let original = source.stamp();
    let mut selected = Selection::scan(&source, limits, policy, metadata, &context, &mut observer)?;
    let (input, file) = source.encoding_input();
    let objects = if original.kind == Kind::Directory {
        let directory = InputDir::from_descriptor(file)?;
        plan::tree::measure_tree_observed(
            plan::tree::Source::Indexed {
                input: &directory,
                named_root: input,
            },
            plan::tree::Encoding {
                buffers,
                limits: plan_limits,
                metadata: &mut selected,
                observer: observer.take(),
            },
            |p| context.report(p),
        )?
    } else {
        if original.bytes > plan_limits.file.max_file_bytes {
            return Err(plan::Error::Limit.into());
        }
        emit(&mut observer, Event::ScanComplete)?;
        selected.take(
            file,
            Path::new(""),
            MetadataSite::File,
            policy.metadata.max_metadata_bytes,
        )?;
        emit(&mut observer, Event::Extracted(Path::new("")))?;
        emit(&mut observer, Event::MetadataComplete)?;
        file.rewind()?;
        let (content, _) = buffers
            .measure(
                file,
                original.bytes,
                plan_limits.file,
                root_file_progress(&mut observer, original.bytes, |p| context.report(p)),
            )
            .map_err(plan::Error::from)?;
        if crate::input::named_info(input)? != crate::input::file_info(file)? {
            return Err(plan::Error::from(crate::Error::SourceChanged).into());
        }
        context.check()?;
        vec![MeasuredObject {
            relative: Default::default(),
            content,
        }]
    };
    source.verify()?;
    selected.complete()?;
    Ok(objects)
}

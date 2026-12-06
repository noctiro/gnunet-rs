//! Admission of distinct literal search labels, retaining term multiplicity.
use gnunet_types::Error;

pub(super) struct Group<T> {
    pub(super) label: T,
    pub(super) mandatory: usize,
    pub(super) optional: usize,
}

/// Assign a query slot to the first occurrence of each decoded label. Callers
/// can borrow either protocol terms or the already decoded manifest labels.
pub(super) fn group<T>(
    terms: impl Iterator<Item = (T, bool)>,
    limit: usize,
    same_label: impl Fn(&T, &T) -> bool,
) -> Result<(Vec<Group<T>>, usize), Error> {
    let mut groups: Vec<Group<T>> = Vec::new();
    let mut mandatory = 0usize;
    for (label, required) in terms {
        mandatory = mandatory
            .checked_add(usize::from(required))
            .ok_or(Error::Overflow)?;
        if let Some(group) = groups
            .iter_mut()
            .find(|group| same_label(&group.label, &label))
        {
            let count = if required {
                &mut group.mandatory
            } else {
                &mut group.optional
            };
            *count = count.checked_add(1).ok_or(Error::Overflow)?;
        } else {
            if groups.len() >= limit {
                return Err(Error::Capacity);
            }
            groups.try_reserve(1).map_err(|_| Error::Capacity)?;
            groups.push(Group {
                label,
                mandatory: usize::from(required),
                optional: usize::from(!required),
            });
        }
    }
    Ok((groups, mandatory))
}

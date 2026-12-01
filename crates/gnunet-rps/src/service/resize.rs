//! Prepare NSE target changes without touching the live peer table.

use super::{Error, GroupId, Random, Service};
use crate::sampler::shuffle;

impl<'i> Service<'i> {
    /// Adapt this group's bounded view/history targets using actual NSE input.
    pub fn resize(
        &mut self,
        group: GroupId<'i>,
        view_size: usize,
        sampler_size: usize,
        now: u64,
        random: &mut impl Random,
    ) -> Result<(), Error> {
        self.guard(now)?;
        if view_size == 0
            || view_size > self.limits.view
            || sampler_size == 0
            || sampler_size > self.limits.sampler
        {
            return Err(Error::InvalidInput);
        }
        let index = self.group_index(group)?;
        let live = &self.groups[index];
        if view_size == live.config.view_size && sampler_size == live.config.sampler_size {
            self.now = now;
            return Ok(());
        }
        let mut stage = self.stage();
        let sampler = if sampler_size != live.sampler.len() {
            let pending =
                live.sampler
                    .prepare_resize(sampler_size, random, stage.remaining_bytes()?)?;
            stage.charge_scratch(pending.bytes()?)?;
            Some(pending)
        } else {
            None
        };
        let view = if live.view.len() > view_size {
            let mut view = stage.scratch_vec(live.view.len())?;
            view.extend_from_slice(&live.view);
            shuffle(&mut view, random)?;
            view.truncate(view_size);
            self.stage_view(group, &mut stage, |stage| stage.copy_peers(&view))?;
            Some(view)
        } else {
            None
        };
        let queue = self.prepare_staged(&stage)?;
        let live = &mut self.groups[index];
        if let Some(sampler) = sampler {
            sampler.publish(&mut live.sampler);
        }
        if let Some(view) = view {
            live.view = view;
        }
        live.config.view_size = view_size;
        live.config.sampler_size = sampler_size;
        self.append(stage, queue);
        self.now = now;
        Ok(())
    }

    /// Adapt every active group and the initial sizes of future subgroups.
    pub fn resize_all(
        &mut self,
        view_size: usize,
        sampler_size: usize,
        now: u64,
        random: &mut impl Random,
    ) -> Result<(), Error> {
        self.guard(now)?;
        for index in 0..self.groups.len() {
            let group = self.groups[index].id;
            self.resize(group, view_size, sampler_size, now, random)?;
        }
        self.config.view_size = view_size;
        self.config.sampler_size = sampler_size;
        Ok(())
    }
}

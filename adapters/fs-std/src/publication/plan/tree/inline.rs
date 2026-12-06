//! Optional, authenticated FULL_DATA for one original directory member.
use super::Error;
use crate::{Buffers, tree::compact_metadata};
use gnunet_fs::{Uri, content::Layout, directory as dir, metadata as md};
use std::{
    fs::File,
    io::{Read, Seek},
};

pub(super) enum Source<'a, 'p> {
    File(&'a mut File),
    Directory(&'a dir::BuildPlan<'p>),
}

#[derive(Default)]
pub(super) struct Scratch {
    data: Vec<u8>,
    order: Vec<usize>,
}

impl Scratch {
    pub(super) fn metadata(
        &mut self,
        source: Source<'_, '_>,
        uri: Uri<'_>,
        base: &md::OwnedUncompressed,
        output_limit: usize,
        buffers: &mut Buffers,
    ) -> Result<Option<md::OwnedUncompressed>, Error> {
        let content = match uri {
            Uri::Content(content) => content,
            Uri::Location(location) => location.content(),
            _ => return Err(Error::Binding),
        };
        let Some(size @ 1..) = dir::inline_content_size(content) else {
            return Ok(None);
        };
        let window =
            dir::inline_metadata_window(uri, base.as_ref().len()).map_err(crate::Error::from)?;
        let max_wire = (*window.end()).min(output_limit);
        let minimum = base
            .as_ref()
            .len()
            .checked_add(size)
            .and_then(|n| n.checked_add(md::ENTRY_BYTES))
            .ok_or(Error::Limit)?;
        if minimum > max_wire {
            return Ok(None);
        }

        let limits = md::Limits {
            max_coded_bytes: max_wire,
            max_plain_bytes: max_wire - md::HEADER_BYTES,
            max_entries: max_wire / md::ENTRY_BYTES,
        };
        let decoded = base.metadata();
        if dir::hints(decoded.items()).next().is_some() {
            return Ok(None);
        }
        crate::resize(&mut self.data, size, 0)?;
        match source {
            Source::File(file) => {
                // This owned descriptor has completed encoding. A failed
                // optional read leaves the already prepared CHK available.
                if file
                    .rewind()
                    .and_then(|()| file.read_exact(&mut self.data))
                    .is_err()
                {
                    return Ok(None);
                }
            }
            Source::Directory(plan) => {
                if plan.write(&mut self.data).map_err(crate::Error::from)? != size {
                    return Err(Error::Binding);
                }
            }
        }
        let layout = Layout::new(content.size);
        buffers.reserve_layout(layout)?;
        let match_result = dir::verify_inline_payload(
            &self.data,
            content,
            dir::InlineBuffers {
                keys: &mut buffers.keys,
                encoded: &mut buffers.block,
            },
            layout.encoded_tree_bytes(),
        );
        let verified = match match_result {
            Ok(verified) => verified,
            Err(dir::Error::Authentication) => return Ok(None),
            Err(error) => return Err(crate::Error::from(error).into()),
        };
        let item = verified.item();
        let wire_bytes = minimum
            .checked_add(item.plugin.map_or(0, <[u8]>::len))
            .ok_or(Error::Limit)?;
        if wire_bytes > max_wire {
            return Ok(None);
        }
        let mut items = Vec::new();
        items
            .try_reserve_exact(decoded.accepted_entries() + 1)
            .map_err(|_| Error::Limit)?;
        items.extend(decoded.items());
        items.push(item);
        crate::resize(&mut self.order, items.len(), 0)?;
        crate::resize(
            &mut buffers.metadata_plain,
            wire_bytes - md::HEADER_BYTES,
            0,
        )?;
        let plan = md::plan_uncompressed(
            &items,
            &mut self.order,
            &mut buffers.metadata_plain,
            limits,
            md::Options {
                max_output_bytes: max_wire,
                ..Default::default()
            },
        )?;
        let size = plan.report().wire_bytes;
        if !window.contains(&size) {
            return Ok(None);
        }
        let mut metadata = Vec::new();
        crate::resize(&mut metadata, size, 0)?;
        plan.write(&mut metadata)?;
        md::OwnedUncompressed::validate(compact_metadata(metadata)?, limits)?
            .ok_or(Error::Binding)
            .map(Some)
    }
}

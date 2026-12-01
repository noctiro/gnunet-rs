use super::{Error, MetadataProvider};
use crate::network::tree_publish::plan::MetadataBody;
use std::{fs::File, path::Path};

#[derive(Clone, Copy)]
pub(in crate::publication) enum MetadataSite {
    File,
    DirectoryHeader,
    DirectoryMember,
}

impl MetadataSite {
    pub(in crate::publication) fn is_directory(self) -> bool {
        !matches!(self, Self::File)
    }
}

pub(in crate::publication) trait MetadataStorage {
    fn prepare_body(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        base: &[u8],
        max_bytes: usize,
    ) -> Result<MetadataBody, Error>;

    /// Finish an object's original metadata in content postorder.
    fn archive(&mut self, body: &mut MetadataBody) -> Result<(), Error> {
        body.finish_archive(|_, _| Err(Error::Binding))
    }
}

impl<P: MetadataProvider> MetadataStorage for P {
    fn prepare_body(
        &mut self,
        source: &File,
        relative: &Path,
        site: MetadataSite,
        base: &[u8],
        max_bytes: usize,
    ) -> Result<MetadataBody, Error> {
        self.prepare(source, relative, site.is_directory(), base, max_bytes)
            .map(MetadataBody::local)
    }
}

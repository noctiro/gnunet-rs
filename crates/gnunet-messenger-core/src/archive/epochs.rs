//! Settled membership snapshots tied to their original epoch vertices.

#[cfg(feature = "alloc")]
use super::index::IndexedRoom;
use super::{ArchiveSink, CommittedGraphPage, Decoder, Encoder, Error, Fault, Limits};
use crate::{
    Hash,
    epoch::EpochMutation,
    epoch::members::{CONTACT_BYTES, MemberSet},
};

#[derive(Clone, Copy)]
pub(crate) struct EpochFact<'a> {
    pub(crate) hash: Hash,
    pub(crate) parents: [Hash; 2],
    pub(crate) mutation: EpochMutation,
    pub(crate) members: MemberSet<'a>,
}

impl<'a> EpochFact<'a> {
    pub(super) fn read(decoder: &mut Decoder<'a>, limits: Limits) -> Result<Self, Error> {
        let hash = decoder.array()?;
        let parents = [decoder.array()?, decoder.array()?];
        let mutation = read_mutation(decoder)?;
        let len = decoder.size(limits.sessions_per_room)?;
        let bytes = decoder.raw(len.checked_mul(CONTACT_BYTES).ok_or(Fault::Overflow)?)?;
        let mut members = Decoder::new(bytes);
        for _ in 0..len {
            members.contact()?;
        }
        let (cells, _) = bytes.as_chunks();
        Ok(Self {
            hash,
            parents,
            mutation,
            members: MemberSet::Encoded(cells),
        })
    }

    pub(super) fn write(self, writer: &mut Encoder<impl ArchiveSink>) -> Result<(), Error> {
        writer.raw(&self.hash)?;
        writer.raw(&self.parents[0])?;
        writer.raw(&self.parents[1])?;
        write_mutation(writer, self.mutation)?;
        writer.size(self.members.len())?;
        for contact in self.members.contacts() {
            writer.contact(contact)?;
        }
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(super) fn matches(self, other: Self) -> bool {
        self.hash == other.hash
            && self.parents == other.parents
            && self.mutation == other.mutation
            && self.members.contacts().eq(other.members.contacts())
    }
}

pub(super) fn read_mutation(
    decoder: &mut super::InputDecoder<impl super::Input>,
) -> Result<EpochMutation, Error> {
    Ok(match decoder.u8()? {
        0 => EpochMutation::Join(decoder.contact()?),
        1 => EpochMutation::Leave(decoder.contact()?),
        2 => EpochMutation::Merge,
        _ => return Err(Fault::Malformed.into()),
    })
}

pub(super) fn write_mutation(
    writer: &mut Encoder<impl ArchiveSink>,
    mutation: EpochMutation,
) -> Result<(), Error> {
    let (tag, contact) = match mutation {
        EpochMutation::Join(at) => (0, Some(at)),
        EpochMutation::Leave(at) => (1, Some(at)),
        EpochMutation::Merge => (2, None),
    };
    writer.u8(tag)?;
    if let Some(at) = contact {
        writer.contact(at)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Default)]
pub(crate) enum ArchivedEpochs<'a> {
    #[default]
    Empty,
    Pages {
        key: &'a Hash,
        pages: &'a [CommittedGraphPage<'a, 'a>],
    },
    #[cfg(feature = "alloc")]
    Index(&'a IndexedRoom),
}

impl<'a> ArchivedEpochs<'a> {
    pub(crate) fn find(self, hash: &Hash) -> Result<Option<EpochFact<'a>>, Error> {
        match self {
            Self::Empty => Ok(None),
            Self::Pages { key, pages } => {
                for page in pages.iter().filter(|page| page.identity().room() == key) {
                    if let Some(fact) = page.epoch(hash)? {
                        return Ok(Some(fact));
                    }
                }
                Ok(None)
            }
            #[cfg(feature = "alloc")]
            Self::Index(room) => Ok(room.epoch(hash)),
        }
    }

    pub(super) fn facts(self) -> impl Iterator<Item = Result<EpochFact<'a>, Error>> {
        let (key, pages) = match self {
            Self::Pages { key, pages } => (Some(key), pages),
            _ => (None, &[][..]),
        };
        let borrowed = pages
            .iter()
            .filter(move |page| Some(page.identity().room()) == key)
            .flat_map(CommittedGraphPage::epochs);
        #[cfg(feature = "alloc")]
        let borrowed = borrowed.chain(
            match self {
                Self::Index(room) => Some(room),
                _ => None,
            }
            .into_iter()
            .flat_map(|room| room.epochs())
            .map(Ok),
        );
        borrowed
    }
}

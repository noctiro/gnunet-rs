//! Budgeted DNS labels and compression shared by decoding and framing reads.

use super::{Reader, storage::Storage};
use crate::{Error, MAX_COMPRESSION_HOPS, MAX_WIRE_NAME_LENGTH, Name};

struct Pointer {
    at: usize,
    target: usize,
}

enum Tail {
    Root(usize),
    Pointer(Pointer),
}

impl<'i> Reader<'i> {
    pub(super) fn read_name<'a>(
        &mut self,
        storage: &mut impl Storage<'i, 'a>,
    ) -> Result<Name<'a>, Error> {
        let mut length = 0;
        match self.name_span(self.pos, self.end, &mut length)? {
            Tail::Root(end) => {
                let name = Name::from_checked_wire(storage.wire(&self.input[self.pos..end])?);
                self.pos = end;
                Ok(name)
            }
            Tail::Pointer(pointer) => self.expand_name(storage, pointer, length),
        }
    }

    fn expand_name<'a>(
        &mut self,
        storage: &mut impl Storage<'i, 'a>,
        pointer: Pointer,
        length: usize,
    ) -> Result<Name<'a>, Error> {
        let end = pointer.at + 2;
        let mut expanded = None;
        let mut used = 0;
        let (tail, trailing_dot) = self.follow_name(pointer, length, |span| {
            let bytes = expanded.get_or_insert([0; MAX_WIRE_NAME_LENGTH]);
            let next = used + span.len();
            bytes[used..next].copy_from_slice(span);
            used = next;
        })?;
        let wire = match &mut expanded {
            Some(bytes) => {
                let next = used + tail.len();
                bytes[used..next].copy_from_slice(tail);
                storage.expanded(&bytes[..next])?
            }
            None => storage.compressed(tail)?,
        };
        let name = Name::from_checked_wire(wire)
            .with_native_parse_hints(trailing_dot, Some(self.input.len() - 1));
        self.pos = end;
        Ok(name)
    }

    pub(super) fn skip_name(&mut self) -> Result<(), Error> {
        let mut length = 0;
        self.pos = match self.name_span(self.pos, self.end, &mut length)? {
            Tail::Root(end) => end,
            Tail::Pointer(pointer) => {
                let end = pointer.at + 2;
                self.follow_name(pointer, length, |_| {})?;
                end
            }
        };
        Ok(())
    }

    // Scan complete labels in one contiguous span. Length counts logical name
    // bytes before the terminating root, across all spans of this name.
    fn name_span(
        &mut self,
        mut pos: usize,
        bound: usize,
        length: &mut usize,
    ) -> Result<Tail, Error> {
        loop {
            if pos >= bound {
                return Err(Error::Truncated);
            }
            self.spend(1)?;
            let tag = self.input[pos];
            if tag == 0 {
                return Ok(Tail::Root(pos + 1));
            }
            if tag & 0xc0 == 0xc0 {
                if pos + 1 >= bound {
                    return Err(Error::Truncated);
                }
                self.spend(1)?;
                let target = (usize::from(tag & 0x3f) << 8) | usize::from(self.input[pos + 1]);
                return Ok(Tail::Pointer(Pointer { at: pos, target }));
            }
            if tag & 0xc0 != 0 {
                return Err(Error::Malformed);
            }
            let label = usize::from(tag);
            let end = pos.checked_add(1 + label).ok_or(Error::Overflow)?;
            if end > bound {
                return Err(Error::Truncated);
            }
            let next = *length + 1 + label;
            if next >= MAX_WIRE_NAME_LENGTH {
                return Err(Error::TooLarge);
            }
            self.spend(label)?;
            *length = next;
            pos = end;
        }
    }

    // Emit nonempty label spans followed by a pointer. Return the validated
    // root-terminated tail separately so a pointer-only chain can borrow it.
    fn follow_name(
        &mut self,
        mut pointer: Pointer,
        mut length: usize,
        mut prefix: impl FnMut(&'i [u8]),
    ) -> Result<(&'i [u8], bool), Error> {
        let bound = self.input.len();
        let mut hops = self
            .limits
            .maximum_compression_hops
            .min(MAX_COMPRESSION_HOPS);
        if self.pos != pointer.at {
            prefix(&self.input[self.pos..pointer.at]);
        }
        loop {
            hops = hops.checked_sub(1).ok_or(Error::Malformed)?;
            let start = pointer.target;
            if start >= bound {
                return Err(Error::Malformed);
            }
            let prefix_len = length;
            match self.name_span(start, bound, &mut length)? {
                Tail::Root(end) => {
                    return Ok((
                        &self.input[start..end],
                        prefix_len != 0 && prefix_len == length,
                    ));
                }
                Tail::Pointer(next) => {
                    if start != next.at {
                        prefix(&self.input[start..next.at]);
                    }
                    pointer = next;
                }
            }
        }
    }
}

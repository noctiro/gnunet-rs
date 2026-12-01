//! Headerless camera rasters identified by their stored structure.

mod c330;
mod rd175;

use super::{Dimensions, Input};

pub(super) const MIME: &[u8] = b"image/x-dcraw";
const CAMERA_MAKE: u32 = 95;
const CAMERA_MODEL: u32 = 96;

#[derive(Clone, Copy)]
pub(in crate::extraction) struct Profile(Camera);

#[derive(Clone, Copy)]
enum Camera {
    MinoltaRd175,
    KodakC330,
}

impl Profile {
    pub(super) fn confirm<E>(
        input: &mut Input<'_, impl FnMut(u64, &mut [u8]) -> Result<(), E>>,
    ) -> Result<Option<Self>, E> {
        if rd175::matches(input)? {
            Ok(Some(Self(Camera::MinoltaRd175)))
        } else if c330::matches(input)? {
            Ok(Some(Self(Camera::KodakC330)))
        } else {
            Ok(None)
        }
    }

    pub(super) fn emit<E>(
        self,
        limit: usize,
        emit: &mut impl FnMut(u32, &[u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let (width, height, make, model): (_, _, &[u8], &[u8]) = match self.0 {
            Camera::MinoltaRd175 => (1534, 986, b"Minolta", b"RD-175"),
            Camera::KodakC330 => (c330::WIDTH, c330::HEIGHT, b"Kodak", b"C330"),
        };
        if let Some(dimensions) = Dimensions::new(width, height) {
            dimensions.emit(emit)?;
        }
        for (kind, text) in [(CAMERA_MAKE, make), (CAMERA_MODEL, model)] {
            if text.len() <= limit {
                emit(kind, text)?;
            }
        }
        Ok(())
    }
}

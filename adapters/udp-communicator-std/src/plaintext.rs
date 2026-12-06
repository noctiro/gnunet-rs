//! Plaintext storage for the original UDP receive step.
use crate::socket::Receipt;
use gnunet_types::Error;
use gnunet_udp_communicator_core::{send::DatagramLayout, wire};
use zeroize::Zeroizing;

pub(super) struct Scratch {
    normal: Zeroizing<Vec<u8>>,
    normal_bytes: usize,
}

impl Scratch {
    pub(super) fn new(layouts: impl IntoIterator<Item = DatagramLayout>) -> Self {
        let normal_bytes = layouts
            .into_iter()
            .map(|layout| layout.maximum_transmitted() - wire::PREFIX)
            .max()
            .unwrap_or_default();
        Self {
            normal: Zeroizing::new(Vec::new()),
            normal_bytes,
        }
    }

    pub(super) fn for_receipt(&mut self, receipt: Receipt) -> Result<Packet<'_>, Error> {
        let bytes = receipt.len().saturating_sub(wire::PREFIX);
        // Short packets cannot be initial KX. This covers BOX candidates at
        // the clear discovery length without warming the heap cache.
        if bytes < wire::CONFIRMATION {
            return Ok(Packet::Short(
                Zeroizing::new([0; wire::CONFIRMATION]),
                bytes,
            ));
        }
        if bytes <= self.normal_bytes {
            if self.normal.is_empty() {
                self.normal = allocate(self.normal_bytes)?;
            }
            return Ok(Packet::Cached(&mut self.normal[..bytes]));
        }
        // The socket receipt and effect admission already bound this extent.
        Ok(Packet::Temporary(allocate(bytes)?))
    }

    pub(super) fn release(&mut self) {
        self.normal = Zeroizing::new(Vec::new());
    }

    #[cfg(test)]
    pub(super) fn retained_bytes(&self) -> usize {
        self.normal.capacity()
    }
}

pub(super) enum Packet<'a> {
    Short(Zeroizing<[u8; wire::CONFIRMATION]>, usize),
    Cached(&'a mut [u8]),
    Temporary(Zeroizing<Vec<u8>>),
}

impl AsMut<[u8]> for Packet<'_> {
    fn as_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Short(buffer, len) => &mut buffer[..*len],
            Self::Cached(buffer) => buffer,
            Self::Temporary(buffer) => buffer,
        }
    }
}

fn allocate(bytes: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut buffer = Zeroizing::new(Vec::new());
    buffer
        .try_reserve_exact(bytes)
        .map_err(|_| Error::Capacity)?;
    buffer.resize(bytes, 0);
    Ok(buffer)
}

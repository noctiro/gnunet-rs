//! Bounded control sequence grammar for ISO 6429 and Teletex.

use super::super::take;
use super::EmbeddedEvent;

pub(in super::super) const MAX_CSI_BYTES: usize = 32;
const MAX_ARGUMENT_BYTES: usize = MAX_CSI_BYTES - 1;

#[derive(Clone, Copy)]
pub(in super::super) enum SequenceFormat {
    Iso6429,
    Teletex,
}

pub(in super::super) struct Csi {
    format: SequenceFormat,
    arguments: [u8; MAX_ARGUMENT_BYTES],
    len: usize,
    final_byte: u8,
}

impl SequenceFormat {
    pub(in super::super) fn read(
        self,
        input: &mut &[u8],
        mut apply: impl FnMut(EmbeddedEvent) -> Option<()>,
    ) -> Option<Csi> {
        let mut arguments = [0; MAX_ARGUMENT_BYTES];
        let mut len = 0;
        let mut after_parameters = false;
        loop {
            let byte = match (self, take(input)?) {
                // ECMA-48 §9 allows SO/SI and high-bit graphic positions
                // in converted control sequences. Teletex keeps its own grammar.
                (Self::Iso6429, byte @ (0x0e | 0x0f)) => {
                    apply(EmbeddedEvent::Shift(byte))?;
                    continue;
                }
                (Self::Iso6429, byte @ 0xa0..=0xfe) => {
                    apply(EmbeddedEvent::HighByte)?;
                    byte & 0x7f
                }
                (_, byte) => byte,
            };
            match byte {
                0x30..=0x3f if !after_parameters => {}
                0x20..=0x2f => after_parameters = true,
                0x40..=0x7e => {
                    return Some(Csi {
                        format: self,
                        arguments,
                        len,
                        final_byte: byte,
                    });
                }
                _ => return None,
            }
            *arguments.get_mut(len)? = byte;
            len += 1;
        }
    }
}

impl Csi {
    pub(in super::super) fn parts(&self) -> (SequenceFormat, &[u8], u8) {
        (self.format, &self.arguments[..self.len], self.final_byte)
    }
}

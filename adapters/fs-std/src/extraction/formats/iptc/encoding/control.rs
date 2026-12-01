//! Control set selection and the width and wire form of a coded dataset.

mod sequence;

pub(super) use sequence::{Csi, MAX_CSI_BYTES, SequenceFormat};

use super::{Area, Control, SingleShift, Slot, presentation::Effect};

#[derive(Clone, Copy, Default)]
pub(super) struct ControlSets {
    pub(super) primary: PrimaryControls,
    pub(super) c1: C1Set,
    width: WidthSelection,
    c1_wire: C1Wire,
}

impl ControlSets {
    pub(super) fn undeclared(width: Width) -> Self {
        let primary = match width {
            Width::Seven => PrimaryControls::Iso646,
            Width::Eight => PrimaryControls::Default8,
        };
        Self {
            primary,
            c1: C1Set::Unassigned,
            width: WidthSelection::Known(width),
            ..Self::default()
        }
    }

    pub(super) fn set_width(&mut self, width: Width) -> Option<()> {
        use WidthSelection::{AssumedSeven, Known, PendingEight, Unspecified};
        match self.width {
            Unspecified => self.width = Known(width),
            PendingEight if width == Width::Eight => self.width = Known(width),
            Known(current) if current == width => {}
            AssumedSeven if width == Width::Seven => {}
            _ => return None,
        }
        Some(())
    }

    pub(super) fn character_string_shift(&mut self) -> bool {
        use WidthSelection::{AssumedSeven, Known, PendingEight, Unspecified};
        match self.width {
            Known(Width::Eight) | PendingEight => false,
            Known(Width::Seven) | AssumedSeven => true,
            Unspecified => {
                self.width = AssumedSeven;
                true
            }
        }
    }

    pub(super) fn retry_as_eight_bit(&mut self, prior: Self) -> Option<()> {
        if prior.width != WidthSelection::AssumedSeven {
            return None;
        }
        // SOS is opaque in an eight-bit dataset. Retry only when the
        // original interpretation could have mistaken payload for a shift.
        self.width = WidthSelection::PendingEight;
        Some(())
    }

    pub(super) fn finish(self) -> Option<()> {
        (self.width != WidthSelection::PendingEight).then_some(())
    }

    pub(super) fn positions_c0(self) -> bool {
        self.primary == PrimaryControls::Iso646 && self.c1.positions_text()
    }

    pub(super) fn primary_control(self, byte: u8) -> Option<Control> {
        use PrimaryControls::{Inis, IsoIr36, IsoIr140, Newspaper, Teletex};

        Some(match (self.primary, byte) {
            (set, 0x0f) if set.locking_shifts() => Control::Lock(Area::Left, Slot::G0),
            (set, 0x0e) if set.locking_shifts() => Control::Lock(Area::Left, Slot::G1),
            (IsoIr36, 0x1c) => Control::Single(SingleShift::SingleByteGl94),
            (Newspaper, 0x1c) => Control::Alternate,
            (Newspaper, _) => Control::Text(Effect::newspaper(byte)?),
            (Inis, 0x1d | 0x1e) => Control::Text(Effect::Character('\n')),
            (IsoIr140, 0x19) => Control::Single(SingleShift::Announced(Slot::G2)),
            (Teletex, 0x19) => Control::Single(SingleShift::Gl94(Slot::G2)),
            (Teletex, 0x1d) => Control::Single(SingleShift::Gl94(Slot::G3)),
            (Teletex, 0x1a) => Control::Text(Effect::Character(' ')),
            (Teletex, 0x08 | 0x0a | 0x0c | 0x0d) => Control::Text(Effect::iso646_position(byte)?),
            (_, _) if self.positions_c0() => Control::Text(Effect::iso646_position(byte)?),
            _ => return None,
        })
    }

    pub(super) fn supplementary(&mut self, final_byte: u8, form: C1Form) -> Option<Control> {
        let control = match (self.c1, final_byte) {
            (C1Set::Unassigned, _) => return None,
            (C1Set::Teletex, b'[') => Control::Sequence(SequenceFormat::Teletex),
            (C1Set::Teletex, byte) => Control::Text(Effect::teletex(byte)?),
            (C1Set::Iso6429(edition), byte) => match (edition, byte) {
                (_, b'N' | b'O') => Control::Single(SingleShift::Iso6429(Slot::single(byte)?)),
                (_, b'[') => Control::Sequence(SequenceFormat::Iso6429),
                (_, b'P' | b']' | b'^' | b'_') => Control::String(ControlString::Command(form)),
                (Edition::Revised, b'X') => Control::String(ControlString::Character(form)),
                (Edition::Revised, b'D') => return None,
                _ => Control::Text(Effect::iso6429(byte)?),
            },
            (_, b'N' | b'O') => Control::Single(SingleShift::Announced(Slot::single(final_byte)?)),
            _ => return None,
        };
        if self.c1_wire == C1Wire::ByWidth {
            self.set_width(match form {
                C1Form::Escaped => Width::Seven,
                C1Form::Raw => Width::Eight,
            })?;
        } else {
            if form == C1Form::Raw {
                self.set_width(Width::Eight)?;
            }
            self.select_c1_wire(C1Wire::Fixed(form))?;
        }
        Some(control)
    }

    pub(super) fn select_c1_wire(&mut self, wire: C1Wire) -> Option<()> {
        if self.c1_wire != C1Wire::Unspecified && self.c1_wire != wire {
            return None;
        }
        self.c1_wire = wire;
        Some(())
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum PrimaryControls {
    #[default]
    Iso646,
    Inis,
    Newspaper,
    IsoIr36,
    Teletex,
    IsoIr140,
    Default8,
    EscapeOnly,
}

impl PrimaryControls {
    pub(super) fn designated(final_byte: u8) -> Option<Self> {
        Some(match final_byte {
            b'@' => Self::Iso646,
            b'B' => Self::Inis,
            b'C' => Self::Newspaper,
            b'D' => Self::IsoIr36,
            b'E' => Self::Teletex,
            b'G' => Self::EscapeOnly,
            b'L' => Self::IsoIr140,
            _ => return None,
        })
    }

    pub(super) fn has_literal_whitespace(self) -> bool {
        !matches!(
            self,
            Self::Inis | Self::Newspaper | Self::Teletex | Self::EscapeOnly
        )
    }

    pub(super) fn has_null_padding(self) -> bool {
        matches!(
            self,
            Self::Iso646 | Self::IsoIr36 | Self::IsoIr140 | Self::Default8
        )
    }

    fn locking_shifts(self) -> bool {
        !matches!(self, Self::Inis | Self::Default8 | Self::EscapeOnly)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Width {
    Seven,
    Eight,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
enum WidthSelection {
    #[default]
    Unspecified,
    Known(Width),
    AssumedSeven,
    PendingEight,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum C1Set {
    Unassigned,
    #[default]
    ImplicitShifts,
    Iso6429(Edition),
    IsoIr105,
    Teletex,
}

impl C1Set {
    pub(super) fn designated(final_byte: u8) -> Option<Self> {
        Some(match final_byte {
            b'C' => Self::Iso6429(Edition::Registered),
            b'G' => Self::IsoIr105,
            b'H' => Self::Teletex,
            _ => return None,
        })
    }

    pub(super) fn revised(final_byte: u8, revision: u8) -> Option<Self> {
        // ECMA-48 §5.3 designates its revised set with revision sequence ESC & @.
        (final_byte == b'C' && revision == b'@').then_some(Self::Iso6429(Edition::Revised))
    }

    pub(super) const fn positions_text(self) -> bool {
        matches!(self, Self::Iso6429(_))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Edition {
    Registered,
    Revised,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum C1Wire {
    #[default]
    Unspecified,
    Fixed(C1Form),
    ByWidth,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum C1Form {
    Escaped,
    Raw,
}

#[derive(Clone, Copy)]
pub(super) enum ControlString {
    Command(C1Form),
    Character(C1Form),
}

pub(super) enum EmbeddedEvent {
    HighByte,
    Shift(u8),
}

impl ControlString {
    pub(super) fn consume(
        self,
        input: &mut &[u8],
        mut apply: impl FnMut(EmbeddedEvent) -> Option<()>,
    ) -> Option<()> {
        let (form, command) = match self {
            Self::Command(form) => (form, true),
            Self::Character(form) => (form, false),
        };
        // ECMA-48 §§5.6 and 9: grammar is independent of the graphic sets.
        // The decoder decides whether SO/SI affect subsequent input.
        loop {
            let byte = super::take(input)?;
            match (form, byte, *input) {
                (C1Form::Raw, 0x9c, _) => return Some(()),
                (C1Form::Escaped, 0x1b, [b'\\', rest @ ..]) => {
                    *input = rest;
                    return Some(());
                }
                (C1Form::Raw, 0x98, _) | (C1Form::Escaped, 0x1b, [b'X', ..]) => return None,
                (_, 0x0e | 0x0f, _) => apply(EmbeddedEvent::Shift(byte))?,
                (_, 0x08..=0x0d | 0x20..=0x7e, _) => {}
                (_, 0xa0..=0xfe, _) => apply(EmbeddedEvent::HighByte)?,
                (_, 0x80..=0xff, _) if !command => apply(EmbeddedEvent::HighByte)?,
                _ if !command => {}
                _ => return None,
            }
        }
    }
}

//! Reconcile scoped-flow interface observations before assigning route authority.
use super::TcpInterfaceObservedAt;
use std::io;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum InterfaceSample<I> {
    Unbound(Option<I>),
    Application(Option<I>),
}

impl<I> InterfaceSample<I> {
    pub(super) const fn is_application(&self) -> bool {
        matches!(self, Self::Application(_))
    }

    pub(super) fn map<T>(self, map: impl FnOnce(I) -> T) -> InterfaceSample<T> {
        match self {
            Self::Unbound(value) => InterfaceSample::Unbound(value.map(map)),
            Self::Application(value) => InterfaceSample::Application(value.map(map)),
        }
    }

    pub(super) fn read(
        include_unbound_interface: bool,
        mut is_bound: impl FnMut() -> bool,
        mut interface: impl FnMut() -> Option<I>,
    ) -> Self {
        let before = is_bound();
        if !before && !include_unbound_interface {
            return Self::Unbound(None);
        }
        let first = interface();
        match (before, is_bound()) {
            (false, false) => Self::Unbound(first),
            (true, false) => Self::Application(None),
            (true, true) if first.is_some() => Self::Application(first),
            (_, true) => {
                // The first read missed the binding or crossed its transition.
                // One more read bracketed by positive reports can recover it.
                let bound = interface();
                Self::Application(if is_bound() { bound } else { None })
            }
        }
    }
}

type Observed<I> = Result<Option<Observation<I>>, BindingChanged>;

/// Observations with weaker authority cannot stand in for an app binding.
pub(super) enum Binding<I> {
    Unbound(Observed<I>),
    Application(Observed<I>),
}

pub(super) struct Observation<I> {
    pub(super) interface: I,
    pub(super) at: TcpInterfaceObservedAt,
}

impl<I> Binding<I> {
    pub(super) const fn application_bound(&self) -> bool {
        matches!(self, Self::Application(_))
    }

    pub(super) fn observe(
        &mut self,
        sample: InterfaceSample<I>,
        at: TcpInterfaceObservedAt,
        same: impl FnOnce(&I, &I) -> bool,
    ) {
        use InterfaceSample::{Application, Unbound};

        let (slot, current) = match (
            &mut *self,
            sample.map(|interface| Observation { interface, at }),
        ) {
            (Self::Unbound(_), Application(current)) => {
                *self = Self::Application(Ok(current));
                return;
            }
            (Self::Unbound(slot), Unbound(current))
            | (Self::Application(slot), Application(current)) => (slot, current),
            (Self::Application(_), Unbound(_)) => return,
        };
        if let Ok(previous) = slot {
            if let (Some(initial), Some(current)) = (&*previous, &current)
                && !same(&initial.interface, &current.interface)
            {
                *slot = Err(BindingChanged);
            } else if previous.is_none() {
                *previous = current;
            }
        }
    }

    pub(super) fn original(&self) -> Result<Option<&Observation<I>>, BindingChanged> {
        match self {
            Self::Unbound(observed) | Self::Application(observed) => {
                Ok(observed.as_ref().map_err(|error| *error)?.as_ref())
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct BindingChanged;

impl From<BindingChanged> for io::Error {
    fn from(_: BindingChanged) -> Self {
        Self::new(
            io::ErrorKind::InvalidData,
            "conflicting TCP flow interface information",
        )
    }
}

use std::{fmt::Debug, panic::Location};

use gnunet_arm_service_core::{ChildId, NativeEffect, NativeTicket, Owner, ServiceId};

pub(super) type TestResult<T = ()> = Result<T, String>;

pub(super) trait Require<T> {
    #[track_caller]
    fn require(self, context: &str) -> TestResult<T>;
}

impl<T, E: Debug> Require<T> for Result<T, E> {
    fn require(self, context: &str) -> TestResult<T> {
        let at = Location::caller();
        self.map_err(|cause| format!("{context} at {at}: {cause:?}"))
    }
}

impl<T> Require<T> for Option<T> {
    fn require(self, context: &str) -> TestResult<T> {
        let at = Location::caller();
        self.ok_or_else(|| format!("{context} at {at}: missing value"))
    }
}

#[track_caller]
pub(super) fn next_spawn<'scope>(
    owner: &mut Owner<'scope, '_, '_, '_>,
) -> TestResult<(NativeTicket<'scope>, ChildId<'scope>, ServiceId<'scope>)> {
    match owner
        .take_native()
        .require("native epoch")?
        .require("spawn")?
    {
        NativeEffect::Spawn {
            ticket,
            child,
            service,
            ..
        } => Ok((ticket, child, service)),
        effect => Err(format!(
            "expected spawn at {}, got {effect:?}",
            Location::caller()
        )),
    }
}

#[track_caller]
pub(super) fn next_term<'scope>(
    owner: &mut Owner<'scope, '_, '_, '_>,
) -> TestResult<(NativeTicket<'scope>, ChildId<'scope>)> {
    match owner
        .take_native()
        .require("native epoch")?
        .require("TERM")?
    {
        NativeEffect::Term { ticket, child } => Ok((ticket, child)),
        effect => Err(format!(
            "expected TERM at {}, got {effect:?}",
            Location::caller()
        )),
    }
}

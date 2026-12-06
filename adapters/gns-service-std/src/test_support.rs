use crate::{Bounds, Close, Operation, Provider, Shared, Value};
use gnunet_gns::EffectKind;
use gnunet_types::{AbsoluteTime, Error};
use std::task::{Context, Poll};

pub(crate) struct Idle;

pub(crate) enum NoOperation {}

impl Operation for NoOperation {
    type Error = Error;
    type Report = ();

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Error> {
        match *self {}
    }
    fn poll(&mut self, _: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Error>> {
        match *self {}
    }
    fn begin_close(&mut self) -> Option<Error> {
        match *self {}
    }
    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Close<(), Error>> {
        match *self {}
    }
}

impl Provider for Idle {
    type Operation = NoOperation;

    fn start(&mut self, _: &EffectKind, _: Bounds) -> Result<NoOperation, Error> {
        Err(Error::Unavailable)
    }
    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Error> {
        None
    }
    fn poll_shared(&mut self, _: &mut Context<'_>) -> Poll<Shared<Error>> {
        Poll::Pending
    }
    fn begin_close(&mut self) -> Option<Error> {
        None
    }
    fn is_closed(&self) -> bool {
        true
    }
}

impl crate::RefreshProvider for Idle {
    type RefreshOperation = NoOperation;

    fn start_refresh(
        &mut self,
        _: crate::RefreshEffect<'_>,
        _: Bounds,
    ) -> Result<NoOperation, Error> {
        Err(Error::Unavailable)
    }
}

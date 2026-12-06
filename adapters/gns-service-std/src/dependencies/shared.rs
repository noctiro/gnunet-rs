//! Per-operation handles to the shared NAMECACHE and DHT drivers.

use super::{Error, Report, cache_ops, guard, remote};
use crate::{Bounds, Close, Operation, Value};
use gnunet_types::AbsoluteTime;
use std::task::{Context, Poll};

enum Handle<'id> {
    Cache(cache_ops::SharedCache<'id>, cache_ops::Token<'id>),
    Remote(remote::SharedRemote<'id>, remote::Token<'id>),
}

/// A retained NAMECACHE or DHT operation with its original driver and token.
pub struct SharedOperation<'id>(Handle<'id>);

impl<'id> SharedOperation<'id> {
    pub(super) fn cache(
        state: &cache_ops::SharedCache<'id>,
        input: cache_ops::Input<'_>,
        bounds: Bounds,
    ) -> Result<Self, Error<'id>> {
        guard(bounds)?;
        let token = state.borrow_mut().admit(input, bounds)?;
        Ok(Self(Handle::Cache(state.clone(), token)))
    }

    pub(super) fn remote(
        state: &remote::SharedRemote<'id>,
        key: &[u8; 64],
        bounds: Bounds,
    ) -> Result<Self, Error<'id>> {
        guard(bounds)?;
        let token = state.borrow_mut().admit(key, bounds)?;
        Ok(Self(Handle::Remote(state.clone(), token)))
    }
}

impl<'id> Operation for SharedOperation<'id> {
    type Error = Error<'id>;
    type Report = Report<'id>;

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Self::Error> {
        // Backend checks the driver guards once for all retained handles.
        None
    }

    fn poll(&mut self, cx: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Self::Error>> {
        match &self.0 {
            Handle::Cache(state, token) => state.borrow_mut().value(*token, cx),
            Handle::Remote(state, token) => state.borrow_mut().value(*token, cx),
        }
    }

    fn begin_close(&mut self) -> Option<Self::Error> {
        match &self.0 {
            Handle::Cache(state, token) => state.borrow_mut().cancel(*token),
            Handle::Remote(state, token) => state.borrow_mut().cancel(*token),
        }
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Close<Self::Report, Self::Error>> {
        match &self.0 {
            Handle::Cache(state, token) => state.borrow_mut().retired(*token, cx),
            Handle::Remote(state, token) => state.borrow_mut().retired(*token, cx),
        }
    }
}

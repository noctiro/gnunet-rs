//! Client sessions for official STATISTICS GET and WATCH operations.
//!
//! GET has no request ID, so one connection has one outstanding GET.

use gnunet_types::Error;
pub use gnunet_wire::official::statistics::{
    PERSIST_BIT, Response, SET_PERSISTENT, SET_RELATIVE, Selector, Set, Statistic, WatchValue,
    confirm_disconnect, encode_disconnect,
};

/// Connection-local WATCH token with a borrowed owner brand. Its numeric wire
/// WID is diagnostic data and cannot authorize operations on another session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WatchId<'a>(u32, crate::statistics_owner::Brand<'a>);
impl WatchId<'_> {
    /// Numeric wire ID, starting at zero; it is not sufficient authority.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}
/// Stable caller storage shared by the short and long-lived STATISTICS owners.
pub use crate::statistics_owner::Instance;

/// A WATCH notification bound to the original selector and connection WID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WatchUpdate<'a> {
    /// Original caller-owned selector, never taken from notification bytes.
    pub selector: Selector<'a>,
    /// Original connection-local watch number.
    pub id: WatchId<'a>,
    /// Server's exact fields.
    pub notification: WatchValue,
}

/// Fixed-capacity WATCH ownership. Selectors borrow caller-owned bytes. Local
/// cancellation suppresses callbacks but does not remove the service's watch;
/// the upstream protocol frees service watches when the connection closes.
pub struct WatchSession<'a, const N: usize> {
    instance: crate::statistics_owner::Brand<'a>,
    watches: [Option<Selector<'a>>; N],
    issued: usize,
    closed: bool,
}
impl<'a, const N: usize> WatchSession<'a, N> {
    /// Create a connection session accepting at most N WATCH requests in total.
    #[must_use]
    pub const fn new(instance: &'a mut Instance) -> Self {
        Self {
            instance: crate::statistics_owner::Brand::new(instance),
            watches: [None; N],
            issued: 0,
            closed: false,
        }
    }
    /// Encode and admit one request atomically. Empty names are literal for
    /// WATCH, unlike GET's wildcard behavior. Capacity/input refusal consumes
    /// neither a slot nor a WID and leaves the destination unchanged.
    pub fn start(
        &mut self,
        selector: Selector<'a>,
        output: &mut [u8],
    ) -> Result<(WatchId<'a>, usize), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.issued >= N {
            return Err(Error::Capacity);
        }
        let id = WatchId(
            u32::try_from(self.issued).map_err(|_| Error::Capacity)?,
            self.instance,
        );
        let size = selector.encode_watch(output)?;
        self.watches[self.issued] = Some(selector);
        self.issued += 1;
        Ok((id, size))
    }
    /// Cancel only the local callback. Its WID is retained as a tombstone and
    /// cannot be reassigned to another watch on this connection.
    /// `id` must have been issued by this same `WatchSession` instance; a WID
    /// from another session cannot identify a watch owned by this one.
    pub fn cancel(&mut self, id: WatchId<'a>) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if id.1 != self.instance {
            return Err(Error::Stale);
        }
        let slot = self
            .watches
            .get_mut(id.0 as usize)
            .filter(|_| (id.0 as usize) < self.issued)
            .ok_or(Error::NotFound)?;
        if slot.take().is_none() {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    /// Bind one notification to its original selector. A cancelled watch is
    /// ignored (`None`). Malformed data or an unknown WID closes the session;
    /// the I/O owner must also retire that connection before starting another.
    pub fn receive(&mut self, input: &[u8]) -> Result<Option<WatchUpdate<'a>>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let result = (|| {
            let notification = WatchValue::decode(input)?;
            let index = usize::try_from(notification.wid).map_err(|_| Error::Malformed)?;
            if index >= self.issued {
                return Err(Error::Malformed);
            }
            Ok(self.watches[index].map(|selector| WatchUpdate {
                selector,
                id: WatchId(notification.wid, self.instance),
                notification,
            }))
        })();
        if result.is_err() {
            self.close();
        }
        result
    }
    /// Retire every original watch, including any future callback authority.
    pub fn close(&mut self) {
        self.watches.fill(None);
        self.closed = true;
    }
    /// Whether this connection session has been retired.
    #[must_use]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
}
/// One bounded GET operation. A rejected response poisons the original operation.
#[derive(Debug)]
pub struct GetSession {
    remaining: usize,
    state: State,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Receiving,
    Complete,
    Failed,
}
impl GetSession {
    /// Supply an explicit maximum number of VALUE responses.
    #[must_use]
    pub const fn new(maximum_values: usize) -> Self {
        Self {
            remaining: maximum_values,
            state: State::Idle,
        }
    }
    /// Encode/admit this request once. Capacity rejection leaves it idle.
    pub fn start(&mut self, selector: Selector<'_>, output: &mut [u8]) -> Result<usize, Error> {
        if self.state != State::Idle {
            return Err(Error::Stale);
        }
        let size = selector.encode_get(output)?;
        self.state = State::Receiving;
        Ok(size)
    }
    /// Consume a complete reply. No reply after completion can revive the operation.
    pub fn receive<'a>(&mut self, input: &'a [u8]) -> Result<Response<'a>, Error> {
        if self.state != State::Receiving {
            return Err(Error::Stale);
        }
        let response = match Response::decode(input) {
            Ok(response) => response,
            Err(error) => {
                self.state = State::Failed;
                return Err(error);
            }
        };
        match response {
            Response::End => self.state = State::Complete,
            Response::Value(_) if self.remaining == 0 => {
                self.state = State::Failed;
                return Err(Error::Capacity);
            }
            Response::Value(_) => self.remaining -= 1,
        }
        Ok(response)
    }
    /// Only the exact official END completes a GET; local socket authority is external.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.state, State::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_get_and_value_bytes() -> Result<(), Error> {
        let selector = Selector {
            subsystem: b"core",
            name: b"peers",
        };
        let mut out = [0; 32];
        let len = selector.encode_get(&mut out)?;
        assert_eq!(&out[..len], b"\x00\x0f\x00\xa9core\0peers\0");
        let value =
            b"\x00\x1b\x00\xaa\x80\x00\x00\x07\x01\x02\x03\x04\x05\x06\x07\x08core\0peers\0";
        let Response::Value(statistic) = Response::decode(value)? else {
            return Err(Error::InvalidInput);
        };
        assert_eq!(statistic.uid(), 7);
        assert!(statistic.persistent());
        assert_eq!(statistic.value, 0x0102_0304_0506_0708);
        assert_eq!(statistic.selector, selector);
        Ok(())
    }
    #[test]
    fn one_original_get_requires_end_and_enforces_its_limit() -> Result<(), Error> {
        let mut session = GetSession::new(1);
        let selector = Selector {
            subsystem: b"",
            name: b"",
        };
        assert_eq!(session.start(selector, &mut [0; 5]), Err(Error::Capacity));
        let mut out = [0; 6];
        session.start(selector, &mut out)?;
        let value = b"\x00\x12\x00\xaa\0\0\0\x01\0\0\0\0\0\0\0\x09\0\0";
        assert!(matches!(session.receive(value)?, Response::Value(_)));
        assert!(!session.is_complete());
        assert_eq!(session.receive(value), Err(Error::Capacity));
        assert_eq!(session.receive(b"\0\x04\0\xab"), Err(Error::Stale));
        let mut session = GetSession::new(0);
        session.start(selector, &mut out)?;
        assert_eq!(session.receive(b"\0\x04\0\xab")?, Response::End);
        assert!(session.is_complete());
        assert_eq!(session.receive(value), Err(Error::Stale));
        Ok(())
    }
    #[test]
    fn malformed_strings_and_eof_are_not_completion() -> Result<(), Error> {
        assert_eq!(
            Response::decode(b"\0\x05\0\xab\0"),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Response::decode(b"\0\x04\0\xabextra"),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            Response::decode(b"\0\x12\0\xaa\0\0\0\0\0\0\0\0\0\0\0\0xx"),
            Err(Error::InvalidInput)
        );
        let mut out = [0xa5; 32];
        assert_eq!(
            Selector {
                subsystem: b"a\0b",
                name: b"x"
            }
            .encode_get(&mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(out, [0xa5; 32]);
        let set = Set {
            selector: Selector {
                subsystem: b"a",
                name: b"b",
            },
            flags: 3,
            value: u64::MAX,
        };
        let len = set.encode(&mut out)?;
        assert_eq!(
            &out[..len],
            b"\0\x14\0\xa8\0\0\0\x03\xff\xff\xff\xff\xff\xff\xff\xffa\0b\0"
        );
        assert_eq!(encode_disconnect(&mut out)?, 4);
        assert_eq!(&out[..4], b"\0\x04\0\xae");
        confirm_disconnect(b"\0\x04\0\xaf")?;
        Ok(())
    }
}

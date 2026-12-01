//! Ownership of the original HTTP/3 receive stream through body and trailers.
use super::{ClientReceive, ClientRequest, Failure, Protocol, ServerReceive, ServerRequest, Task};
use bytes::Buf;
use std::task::{Context, Poll};

pub(super) enum Receive {
    Opening(Task<ClientRequest>),
    Resolving(Task<(http::Request<()>, ServerRequest)>),
    Response(Task<(http::Response<()>, ClientReceive)>),
    ClientData(ClientReceive),
    ServerData(ServerReceive),
    ClientTrailers(ClientReceive),
    ServerTrailers(ServerReceive),
    Ready,
    Consumed,
}

impl Receive {
    pub(super) fn body_done(&self) -> bool {
        matches!(self, Self::Ready | Self::Consumed)
    }

    pub(super) fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
        push: impl FnMut(&[u8]) -> Result<usize, Protocol>,
    ) -> Result<Option<usize>, Failure> {
        let data = match self {
            Self::ClientData(stream) => receive_data(stream.poll_recv_data(cx), push)?,
            Self::ServerData(stream) => receive_data(stream.poll_recv_data(cx), push)?,
            _ => return Ok(None),
        };
        match data {
            Poll::Pending => Ok(None),
            Poll::Ready(Some(read)) => Ok((read != 0).then_some(read)),
            Poll::Ready(None) => {
                *self = match std::mem::replace(self, Self::Ready) {
                    Self::ClientData(stream) => Self::ClientTrailers(stream),
                    Self::ServerData(stream) => Self::ServerTrailers(stream),
                    other => other,
                };
                Ok(Some(0))
            }
        }
    }
}

fn receive_data(
    input: Poll<Result<Option<impl Buf>, h3::error::StreamError>>,
    mut push: impl FnMut(&[u8]) -> Result<usize, Protocol>,
) -> Result<Poll<Option<usize>>, Failure> {
    let mut bytes = match input? {
        Poll::Pending => return Ok(Poll::Pending),
        Poll::Ready(None) => return Ok(Poll::Ready(None)),
        Poll::Ready(Some(bytes)) => bytes,
    };
    let mut read = 0_usize;
    while bytes.has_remaining() {
        let chunk = bytes.chunk();
        if chunk.is_empty() {
            return Err(Protocol::Conflict.into());
        }
        read = read.checked_add(push(chunk)?).ok_or(Protocol::Overflow)?;
        bytes.advance(chunk.len());
    }
    Ok(Poll::Ready(Some(read)))
}

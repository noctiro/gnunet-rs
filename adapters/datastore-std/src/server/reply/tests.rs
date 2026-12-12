use super::*;
use gnunet_wire::official::datastore::{DATA_LEN, Response};

#[test]
fn query_end_uses_the_prepared_header_on_miss_and_failed_read() -> Result<(), ProtocolError> {
    for selected in [None, Some(DATA_LEN + 128), Some(DATA_LEN + 256)] {
        let mut status = None;
        let recovered = FrameBuffer::zeroed(DATA_LEN + 128, 0)?;
        let mut output = ReplyFrame::new(ReplyKind::Query, &mut status, Some(recovered));
        let initial = output.prepare(HEADER_LEN)?;
        let bytes = match selected {
            Some(size) => output.prepare(size)?,
            None => initial,
        };
        bytes.fill(0x75);
        let length = Response::End.encode(bytes)?;
        let Reply::End(header) = output.finish(length, None)? else {
            return Err(ProtocolError::Conflict);
        };
        assert_eq!(Response::decode(&header)?, Response::End);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn only_a_complete_data_write_can_supply_the_next_query() -> Result<(), Box<dyn std::error::Error>>
{
    use crate::server::{Limits, request};
    use gnunet_service_runtime::connection::Connection;
    use gnunet_wire::official::{
        AbsoluteTime,
        datastore::{Data, Request},
    };
    use std::future::poll_fn;
    use tokio::{io::AsyncReadExt, net::UnixStream};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let (mut client, socket) = UnixStream::pair()?;
        let limits = Limits {
            io_slice_bytes: 17,
            ..Limits::default()
        };
        let mut io = Framed::new(Connection::from_unix(socket), limits.framing())?;
        let mut replies = Replies::default();
        let mut query = FrameBuffer::zeroed(Request::Replication.encoded_len()?, 0)?;
        Request::Replication.encode(&mut query)?;
        let request = request::prepare(query.input(), |_| Ok(()))?;
        let data = Response::Data(Data {
            reservation: 0,
            kind: 1,
            priority: 2,
            anonymity: 3,
            replication: 4,
            uid: 5,
            expiration: AbsoluteTime::from_micros(6),
            key: &[0x23; 64],
            value: &[0x45; 128],
        });
        let mut frame = FrameBuffer::zeroed(DATA_LEN + 128, 0)?;
        let length = data.encode(&mut frame)?;
        let original = frame.as_ptr();
        replies.enqueue(&mut io, 1, Reply::Owned(frame.freeze()))?;
        while io.queued_frames() != 0 {
            assert!(replies.take_for(&request).is_none());
            poll_fn(|cx| replies.poll_write(&mut io, cx)).await?;
        }
        let mut received = vec![0; length];
        client.read_exact(&mut received).await?;
        assert_eq!(Response::decode(&received)?, data);
        assert!(replies.take_for(&Err(ProtocolError::Malformed)).is_none());
        let recovered = replies.take_for(&request).ok_or(ProtocolError::NotReady)?;
        assert!(recovered.iter().all(|byte| *byte == 0));
        let mut status = None;
        let mut output = ReplyFrame::new(ReplyKind::Query, &mut status, Some(recovered));
        output.prepare(HEADER_LEN)?;
        assert_eq!(output.prepare(length)?.as_ptr(), original);
        Ok(())
    })
}

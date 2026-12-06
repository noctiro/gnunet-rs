//! Reordered receive ownership and duplicate leaf delivery.

use super::{Error as TransferError, Framed, NodeRef, Phase, Query, ReadStep, Source, Window};
use gnunet_fs::content::{BLOCK_BYTES, Layout, TAG_BYTES, encode_data};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Limits, ReceiveStorage},
};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::fs::{BlockType, CLIENT_PUT_PREFIX, ClientPut, Response};
use std::{future::poll_fn, io, time::Duration};
use tokio::io::{AsyncWrite, AsyncWriteExt};

type TestError = Box<dyn std::error::Error>;

async fn receive(
    framed: &mut Framed<u64>,
    sender: &mut (impl AsyncWrite + Unpin),
    block: &[u8],
) -> Result<*const u8, TestError> {
    let response = Response::Put(ClientPut {
        block_type: BlockType::DBLOCK,
        expiration: AbsoluteTime::NEVER,
        last_transmission: AbsoluteTime::from_micros(0),
        num_transmissions: 0,
        respect_offered: 0,
        block,
    });
    let mut wire = vec![0; response.encoded_len()?];
    response.encode(&mut wire)?;
    let read = async {
        loop {
            match poll_fn(|cx| framed.poll_read(cx)).await? {
                ReadStep::Progress { complete: true, .. } => return Ok::<_, io::Error>(()),
                ReadStep::Progress { .. } => {}
                ReadStep::Eof => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    };
    let (written, received) = tokio::join!(sender.write_all(&wire), read);
    written?;
    received?;
    let frame = framed.frame().ok_or(Error::NotReady)?;
    assert_eq!(frame, wire);
    Ok(frame[CLIENT_PUT_PREFIX..].as_ptr())
}

#[tokio::test]
async fn window_moves_native_blocks_and_drops_each_after_its_last_leaf() -> Result<(), TestError> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let mut first = vec![0; BLOCK_BYTES + TAG_BYTES];
        let mut second = vec![0; BLOCK_BYTES + TAG_BYTES];
        let first_key = encode_data(&vec![1; BLOCK_BYTES], &mut first)?.key();
        let second_key = encode_data(&vec![2; BLOCK_BYTES], &mut second)?.key();
        let layout = Layout::new(3 * BLOCK_BYTES as u64);
        let mut window = Window::default();
        let first_ref = NodeRef::new(layout.leaf(0)?, first_key);
        window.add(first_ref);
        window.add(NodeRef::new(layout.leaf(1)?, second_key));
        let mut alias_key = first_key;
        alias_key.key[0] ^= 1;
        let alias = NodeRef::new(layout.leaf(2)?, alias_key);
        window.add(alias);
        assert!(
            window
                .queue_next(|_, _| Err(TransferError::from(Error::Capacity)))
                .is_err()
        );
        let mut queued = Vec::new();
        for _ in 0..3 {
            window.queue_next(|origin, request| {
                queued.push((origin, request.key().query));
                Ok(())
            })?;
        }
        assert_eq!(queued, [(0, first_key.query), (1, second_key.query)]);
        for slot in &mut window.slots {
            if let Source::Query(query) = &mut slot.source {
                assert!(matches!(query.phase, Phase::Queued));
                query.phase = Phase::Written;
            }
        }

        #[cfg(unix)]
        let (mut sender, connection) = {
            let (sender, stream) = tokio::net::UnixStream::pair()?;
            (sender, Connection::from_unix(stream))
        };
        #[cfg(not(unix))]
        let (mut sender, connection) = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let (sender, connection) = tokio::join!(
                tokio::net::TcpStream::connect(listener.local_addr()?),
                listener.accept()
            );
            (sender?, Connection::from_tcp(connection?.0))
        };
        let frame_bytes = CLIENT_PUT_PREFIX + BLOCK_BYTES + TAG_BYTES;
        let mut framed = Framed::with_receive_storage(
            connection,
            Limits {
                frame_bytes,
                ordinary: Budget {
                    frames: 1,
                    bytes: frame_bytes,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: frame_bytes,
            },
            ReceiveStorage::TransferLarge,
        )?;
        let stale_address =
            receive(&mut framed, &mut sender, &vec![3; BLOCK_BYTES + TAG_BYTES]).await?;
        window.accept(&mut framed)?;
        assert!(window.front_frame().is_none());
        assert_eq!(framed.retained_storage_bytes()?, frame_bytes);
        let second_address = receive(&mut framed, &mut sender, &second).await?;
        assert_eq!(second_address, stale_address);
        window.accept(&mut framed)?;
        assert!(window.front_frame().is_none());

        // A replacement connection only reissues unsettled queries. The
        // reordered second result still belongs to the original window.
        window.rewind_queries();
        let mut retried = Vec::new();
        for _ in 0..3 {
            window.queue_next(|origin, request| {
                retried.push((origin, request.key().query));
                Ok(())
            })?;
        }
        assert_eq!(retried, [(0, first_key.query)]);
        let Source::Query(query) = &mut window.slots[0].source else {
            return Err(Error::Stale.into());
        };
        query.phase = Phase::Written;

        let first_address = receive(&mut framed, &mut sender, &first).await?;
        window.accept(&mut framed)?;
        assert_eq!(framed.retained_storage_bytes()?, 0);

        let first_block = window.block()?;
        assert_eq!(first_block.bytes().as_ptr(), first_address);
        let mut output = vec![0xa7; BLOCK_BYTES];
        let first_plaintext = first_ref
            .open_hashed(&first_block, &mut output)?
            .data()
            .ok_or(Error::Malformed)?;
        assert!(first_plaintext.iter().all(|byte| *byte == 1));
        assert!(window.release()?.is_none());
        assert_eq!(window.block()?.bytes().as_ptr(), second_address);
        let second_frame = window.release()?.ok_or(Error::NotReady)?;
        framed.recycle_body_frame(second_frame.into_frame());
        assert_eq!(framed.retained_storage_bytes()?, frame_bytes);
        assert!(matches!(
            window.slots[1].source,
            Source::Query(Query {
                phase: Phase::Delivered,
                ..
            })
        ));
        let last_leaf = window.block()?;
        assert_eq!(last_leaf.bytes(), first);
        assert_eq!(last_leaf.bytes().as_ptr(), first_address);
        assert!(matches!(
            alias.open_hashed(&last_leaf, &mut output),
            Err(Error::Authentication)
        ));
        assert!(output.iter().all(|byte| *byte == 0));
        let first_frame = window.release()?.ok_or(Error::NotReady)?;
        assert_eq!(first_frame.ciphertext().bytes().as_ptr(), first_address);
        framed.recycle_body_frame(first_frame.into_frame());
        assert!(!window.has_pending());
        assert!(window.slots.is_empty());
        let reused = receive(&mut framed, &mut sender, &first).await?;
        assert_eq!(reused, second_address);
        window.accept(&mut framed)?;
        receive(&mut framed, &mut sender, &[]).await?;
        window.accept(&mut framed)?;
        assert!(framed.frame().is_none());
        Ok::<_, TestError>(())
    })
    .await?
}

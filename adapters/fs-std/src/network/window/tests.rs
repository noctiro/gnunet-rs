//! Reordered receive ownership and duplicate leaf delivery.
#![expect(
    clippy::panic_in_result_fn,
    reason = "The test checks native allocation identity after fallible socket setup"
)]

use super::{Framed, NodeRef, Phase, Query, ReadStep, Source, Window};
use gnunet_fs::content::{BLOCK_BYTES, BlockKey, Layout, TAG_BYTES};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Limits, ReceiveStorage},
};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::fs::{BlockType, CLIENT_PUT_PREFIX, ClientPut, Response};
use std::{future::poll_fn, io, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
};

type TestError = Box<dyn std::error::Error>;

async fn receive(
    framed: &mut Framed<u64>,
    sender: &mut TcpStream,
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
        let first = vec![1; BLOCK_BYTES + TAG_BYTES];
        let second = vec![2; BLOCK_BYTES + TAG_BYTES];
        let key = |block: &[u8]| BlockKey {
            key: [0; 64],
            query: gnunet_crypto::hash512(block),
        };
        let layout = Layout::new(3 * BLOCK_BYTES as u64);
        let mut window = Window::default();
        window.add(NodeRef::new(layout.leaf(0)?, key(&first)));
        window.add(NodeRef::new(layout.leaf(1)?, key(&second)));
        window.add(NodeRef::new(layout.leaf(2)?, key(&first)));
        for slot in &mut window.slots {
            if let Source::Query(query) = &mut slot.source {
                query.phase = Phase::Written;
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let (sender, connection) = tokio::join!(
            TcpStream::connect(listener.local_addr()?),
            listener.accept()
        );
        let mut sender = sender?;
        let (connection, _) = connection?;
        let frame_bytes = CLIENT_PUT_PREFIX + BLOCK_BYTES + TAG_BYTES;
        let mut framed = Framed::with_receive_storage(
            Connection::from_tcp(connection),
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
        let second_address = receive(&mut framed, &mut sender, &second).await?;
        window.accept(&mut framed)?;
        assert!(window.front_frame().is_none());
        let first_address = receive(&mut framed, &mut sender, &first).await?;
        window.accept(&mut framed)?;
        assert_eq!(framed.retained_storage_bytes()?, 0);

        assert_eq!(window.block()?.as_ptr(), first_address);
        window.release()?;
        assert_eq!(window.block()?.as_ptr(), second_address);
        window.release()?;
        assert!(matches!(
            window.slots[1].source,
            Source::Query(Query {
                phase: Phase::Delivered,
                ..
            })
        ));
        let last_leaf = window.block()?;
        assert_eq!(last_leaf, first);
        assert_eq!(last_leaf.as_ptr(), first_address);
        window.release()?;
        assert!(!window.has_pending());
        assert!(window.slots.is_empty());
        Ok::<_, TestError>(())
    })
    .await?
}

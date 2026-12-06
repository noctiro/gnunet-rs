use super::{Mode, ReadStep};
use crate::{Limits, ipc};
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordType};
use gnunet_service_runtime::{connection::Connection, framing::Framed};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::identity::{KEY_LEN, SecretKeyView};
use std::{error, future::poll_fn, net::Ipv4Addr, ptr, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    time::timeout,
};

type Test = Result<(), Box<dyn error::Error + Send + Sync>>;

#[test]
fn stream_record_moves_exact_receive_backing() -> Test {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { timeout(Duration::from_secs(5), transfer_record()).await? })
}

async fn transfer_record() -> Test {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let stream = TcpStream::connect(listener.local_addr()?).await?;
    let (mut peer, _) = listener.accept().await?;
    let limits = Limits::default();
    let mut framed = Framed::<()>::with_receive_storage(
        Connection::from_tcp(stream),
        limits.framing(),
        Mode::Monitor.receive_storage(),
    )?;

    let record = RecordData {
        expiration_time: 123,
        record_type: RecordType::TXT,
        flags: RecordFlags::from_bits_preserve(0),
        data: &[b'a'; 2048],
    };
    let mut records = vec![0; record.encoded_len()?];
    record.encode(&mut records)?;
    let mut key = [3; KEY_LEN];
    key[..4].copy_from_slice(&RecordType::EDKEY.value().to_be_bytes());
    let result = ipc::Response::Records {
        rid: 0,
        zone: SecretKeyView::new(&key)?,
        label: ipc::CString::new(b"stream")?,
        expires: AbsoluteTime::from_micros(123),
        records: ipc::Records::new(&records, 1)?,
    };
    let mut sent = vec![0; result.encoded_len()?];
    result.encode(&mut sent)?;
    peer.write_all(&sent).await?;

    loop {
        match poll_fn(|cx| framed.poll_read(cx)).await? {
            ReadStep::Progress { complete: true, .. } => break,
            ReadStep::Progress { .. } => {}
            ReadStep::Eof => return Err(Error::Truncated.into()),
        }
    }
    let input = framed.frame().ok_or(Error::NotReady)?;
    assert!(matches!(
        ipc::Response::decode(input)?,
        ipc::Response::Records { .. }
    ));
    let original = input.as_ptr();
    assert!(matches!(
        framed.try_take_frame(sent.len() - 1),
        Err(Error::Capacity)
    ));
    assert_eq!(framed.frame(), Some(sent.as_slice()));
    let frame = framed
        .try_take_frame(limits.frame_bytes)?
        .ok_or(Error::NotReady)?;
    assert!(ptr::eq(frame.bytes().as_ptr(), original));
    assert_eq!(frame.retained_bytes(), sent.len());
    assert_eq!(frame.bytes(), sent.as_slice());
    assert!(framed.frame().is_none());
    Ok(())
}

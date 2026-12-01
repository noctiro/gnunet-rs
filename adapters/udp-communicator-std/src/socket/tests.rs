use super::{DatagramSocket, Receipt, SocketPolicy};
use gnunet_types::Error;
use std::time::Duration;
use tokio::{net::UdpSocket, time::timeout};

type TestError = Box<dyn std::error::Error>;

async fn receive(
    sender: &UdpSocket,
    socket: &mut DatagramSocket,
    payload: &[u8],
) -> Result<Receipt, TestError> {
    sender.send_to(payload, socket.local_address()).await?;
    let receipt = timeout(Duration::from_secs(2), socket.receive()).await??;
    if receipt.address() != sender.local_addr()? || socket.bytes(receipt)? != payload {
        return Err("receipt lost its original sender or payload".into());
    }
    Ok(receipt)
}

#[tokio::test(flavor = "current_thread")]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert actual receive and retirement facts"
)]
async fn scan_socket_reuses_a_retired_buffer_without_rebinding_live_receipts()
-> Result<(), TestError> {
    let sender = UdpSocket::bind("127.0.0.1:0").await?;
    let mut first = DatagramSocket::bind("127.0.0.1:0".parse()?, SocketPolicy::default())?;
    let mut selected = DatagramSocket::adopt_scan(UdpSocket::bind("127.0.0.1:0").await?, &first)?;
    let held = receive(&sender, &mut first, b"first").await?;
    let old = receive(&sender, &mut selected, b"scan").await?;
    assert_eq!(first.consume(old), Err(Error::Stale));
    assert_eq!(selected.bytes(held), Err(Error::Stale));
    let storage = selected.bytes(old)?.as_ptr().addr();
    selected.close();
    assert_eq!(selected.bytes(old), Err(Error::Stale));

    let mut replacement =
        DatagramSocket::adopt_scan(UdpSocket::bind("127.0.0.1:0").await?, &first)?;
    let current = receive(&sender, &mut replacement, b"next").await?;
    assert_eq!(replacement.bytes(current)?.as_ptr().addr(), storage);
    assert_eq!(replacement.consume(old), Err(Error::Stale));
    assert_eq!(
        timeout(Duration::from_secs(2), first.receive()).await??,
        held
    );
    assert_eq!(first.bytes(held)?, b"first");
    first.consume(held)?;
    replacement.consume(current)?;
    Ok(())
}

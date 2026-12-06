use super::*;
use gnunet_wire::official::{MessageHeader, MessageType, cadet::Request};
use std::{error::Error as StdError, path::PathBuf};
use tokio::{io::AsyncWriteExt, net::UnixListener, time::timeout};

type Failure = Box<dyn StdError + Send + Sync>;

struct Socket(PathBuf);

impl Drop for Socket {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

async fn next<'id>(client: &mut Client<'id, '_>) -> Result<Step<'id>, Error> {
    loop {
        let event = client.drive(None).await?;
        if !matches!(event, Step::Activity { .. }) {
            return Ok(event);
        }
    }
}

#[test]
fn owned_send_preserves_refusals_and_bounds_retained_storage() -> Result<(), Failure> {
    const MESSAGE: [u8; 8] = [0, 8, 0x12, 0x34, 1, 2, 3, 4];
    const PRIORITY: u32 = 19;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    runtime.block_on(timeout(Duration::from_secs(5), async {
        let path = PathBuf::from(format!("/tmp/gnrs-cadet-send-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path)?;
        let socket = Socket(path);
        let mut instance = Instance::new();
        let mut ports = [];
        let mut slots = [ChannelSlot::new()];
        let mut client = Client::new(
            &mut instance,
            EndpointSource::unix(socket.0.clone()),
            &mut ports,
            &mut slots,
            Limits::default(),
        )?;
        assert!(matches!(next(&mut client).await?, Step::Connected(_)));
        let (mut service, _) = listener.accept().await?;
        let channel = client.open([1; 32], [2; 64])?;
        assert!(matches!(next(&mut client).await?, Step::Written(_)));

        for (headroom, reused) in [
            (DATA_PREFIX + HEADER_LEN, true),
            (client.limits.frame_bytes, false),
        ] {
            let message = FrameBuffer::copy_from(&MESSAGE, headroom)?;
            let address = message.as_ptr();
            let Err(rejected) = client.send_owned(channel, PRIORITY, message) else {
                return Err("send was admitted without credit".into());
            };
            assert_eq!(rejected.reason, ProtocolError::WouldBlock);
            assert_eq!(rejected.value.as_ptr(), address);
            assert_eq!(rejected.value.bytes(), MESSAGE);
            assert!(client.pending_transmit().is_none());

            let mut ack = [0; gnunet_wire::official::cadet::CHANNEL_LEN];
            Response::Ack {
                channel: channel.wire_id(),
            }
            .encode(&mut ack)?;
            service.write_all(&ack).await?;
            assert!(matches!(
                next(&mut client).await?,
                Step::Credit { available: 1, .. }
            ));

            let transmit = client
                .send_owned(channel, PRIORITY, rejected.value)
                .map_err(|r| r.reason)?;
            assert_eq!(client.channel_info(channel)?.send_credit, 0);
            let mut observed = false;
            let removed = client
                .physical
                .framing_mut()
                .ok_or("missing native send queue")?
                .remove_unwritten(
                    |origin, wire| {
                        observed = true;
                        assert_eq!(origin, transmit);
                        assert_eq!(wire[DATA_PREFIX..].as_ptr() == address, reused);
                        assert_eq!(
                            Request::decode(wire),
                            Ok(Request::Data {
                                channel: channel.wire_id(),
                                priority: PRIORITY,
                                messages: &MESSAGE,
                            })
                        );
                        false
                    },
                    |_, _| {},
                );
            assert!(observed);
            assert_eq!(removed, 0);
            assert!(
                matches!(next(&mut client).await?, Step::Written(result) if result.transmit == transmit)
            );
        }
        Ok::<(), Failure>(())
    }))??;
    Ok(())
}

#[test]
fn blocked_data_keeps_and_transfers_original_receive_allocation() -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _entered = runtime.enter();
    runtime.block_on(timeout(Duration::from_secs(5), async {
        let path = PathBuf::from(format!(
            "/tmp/gnrs-cadet-storage-{}.sock",
            std::process::id()
        ));
        let listener = UnixListener::bind(&path)?;
        let socket = Socket(path);
        let mut instance = Instance::new();
        let mut ports = [];
        let mut slots = [ChannelSlot::new()];
        let mut client = Client::new(
            &mut instance,
            EndpointSource::unix(socket.0.clone()),
            &mut ports,
            &mut slots,
            Limits {
                io_slice_bytes: 701,
                ..Limits::default()
            },
        )?;
        assert!(matches!(next(&mut client).await?, Step::Connected(_)));
        let (mut service, _) = listener.accept().await?;
        let channel = client.open([1; 32], [2; 64])?;
        assert!(matches!(next(&mut client).await?, Step::Written(_)));

        let mut message = vec![0x5a; 8192];
        MessageHeader::from_total_size(MessageType::new(0x1234), message.len())?
            .encode(&mut message)?;
        let mut wire = vec![0; DATA_PREFIX + message.len()];
        Response::Data {
            channel: channel.wire_id(),
            priority: 19,
            messages: &message,
        }
        .encode(&mut wire)?;
        // The socket can hold less than one frame. Drive the writer alongside
        // the client so backpressure does not stall the fixture itself.
        let expected = wire.clone();
        let writer = tokio::spawn(async move {
            service.write_all(&wire).await?;
            service.write_all(&wire).await?;
            Ok::<_, io::Error>(service)
        });
        let Step::Data(first) = next(&mut client).await? else {
            return Err("missing first original DATA".into());
        };
        let receipt = first.delivery();
        drop(first.into_frame());

        let mut pointer = None;
        for _ in 0..2 {
            assert!(matches!(
                next(&mut client).await?,
                Step::Blocked {
                    reason: ProtocolError::WouldBlock,
                    input_retained: true,
                    ..
                }
            ));
            let retained = client
                .physical
                .framing()
                .and_then(|rx| rx.frame())
                .ok_or("complete original input disappeared on refusal")?;
            assert_eq!(retained, expected);
            assert_eq!(*pointer.get_or_insert(retained.as_ptr()), retained.as_ptr());
        }
        let _service = writer.await??;

        let ack = client.receive_done(receipt)?;
        assert!(
            matches!(next(&mut client).await?, Step::Written(written) if written.transmit == ack)
        );
        let Step::Data(second) = next(&mut client).await? else {
            return Err("missing retried original DATA".into());
        };
        assert_eq!(Some(second.frame().as_ptr()), pointer);
        assert_eq!(second.messages(), message);
        assert_eq!(second.priority(), 19);
        assert_ne!(second.delivery(), receipt);
        assert!(client.channel_info(channel)?.receive_pending);
        Ok::<(), Failure>(())
    }))??;
    Ok(())
}

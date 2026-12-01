use super::{Framing, HEADER, Output, PACKET_PREFIX, poll_stdin, receive};
use crate::{Epoch, Stamp};
use gnunet_wire::official::{FrameBuffer, vpn::Helper};
use std::{
    cell::Cell,
    error::Error,
    rc::Rc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::Instant,
};

fn epoch() -> Epoch {
    Epoch(Rc::new(Stamp {
        alive: Cell::new(true),
        route_table: None,
    }))
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "The fixture checks the actual helper envelope and original allocation"
)]
fn stdin_reuses_copy_storage_without_changing_owned_transfer_or_stream_framing()
-> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let epoch = epoch();
            let until = Instant::now() + Duration::from_secs(1);
            let mut output = Output::new(Framing::Helper, 1280);
            let mut ipv6 = [0; 40];
            ipv6[0] = 0x60;
            ipv6[7] = 64;
            let cancelled = output.queue(&epoch, ipv6.as_slice().into(), until)?;
            let (_, copied) = output.pending().ok_or("missing copied helper frame")?;
            let copied_address = copied.as_ptr();
            assert_eq!(output.take().map(|p| p.id), Some(cancelled));

            let mut storage = FrameBuffer::copy_from(&ipv6, PACKET_PREFIX)?;
            let address = storage.as_ptr();
            let owned = output.queue(&epoch, storage.input(), until)?;
            assert!(storage.is_empty());
            let (_, bytes) = output.pending().ok_or("missing transferred helper frame")?;
            let frame = Helper::decode(bytes)?;
            assert_eq!(frame.flags, 0);
            assert_eq!(frame.protocol, 0x86dd);
            assert_eq!(frame.packet, ipv6);
            assert_eq!(frame.packet.as_ptr(), address);
            assert_eq!(output.take().map(|p| p.id), Some(owned));

            let mut ipv4 = [0; 20];
            ipv4[0] = 0x45;
            ipv4[3] = 20;
            ipv4[8] = 63;
            let written = output.queue(&epoch, ipv4.as_slice().into(), until)?;
            let (_, bytes) = output.pending().ok_or("missing replacement helper frame")?;
            assert_eq!(bytes.as_ptr(), copied_address);
            assert_eq!(bytes.len(), PACKET_PREFIX + ipv4.len());

            let (mut stdin, mut reader) = tokio::io::duplex(ipv4.len());
            let mut cx = Context::from_waker(Waker::noop());
            let mut wire = [0; PACKET_PREFIX + 20];
            assert!(poll_stdin(&mut output, Some(&mut stdin), &mut cx).is_pending());
            assert_eq!(
                output.original().map(|p| p.id.helper_accepted_prefix()),
                Some(ipv4.len())
            );
            reader.read_exact(&mut wire[..ipv4.len()]).await?;
            let Poll::Ready(Ok(Some(p))) = poll_stdin(&mut output, Some(&mut stdin), &mut cx)
            else {
                return Err("missing completed helper packet".into());
            };
            assert_eq!(p.id, written);
            assert_eq!(p.id.helper_accepted_prefix(), wire.len());
            assert_eq!(p.raw_bytes, ipv4.len());
            reader.read_exact(&mut wire[ipv4.len()..]).await?;
            let frame = Helper::decode(&wire)?;
            assert_eq!(frame.flags, 0);
            assert_eq!(frame.protocol, 0x0800);
            assert_eq!(frame.packet, ipv4);

            let interrupted = output.queue(&epoch, ipv6.as_slice().into(), until)?;
            assert!(poll_stdin(&mut output, Some(&mut stdin), &mut cx).is_pending());
            let retired = output
                .retire()
                .ok_or("missing partially exposed original")?;
            assert_eq!(retired, interrupted);
            assert_eq!(retired.helper_accepted_prefix(), ipv4.len());
            assert!(output.pending().is_none());
            Ok(())
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Checks partial stream framing and exact storage reuse on a controlled duplex pipe"
)]
fn stdout_reuses_the_frame_buffer_after_the_loan_is_released() -> Result<(), Box<dyn Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let lifetime = Duration::from_secs(1);
            let epoch = epoch();
            let mut raw = [0; 40];
            raw[0] = 0x60;
            raw[7] = 64;
            let mut wire = [0; PACKET_PREFIX + 40];
            let n = Helper {
                flags: 0,
                protocol: 0x86dd,
                packet: &raw,
            }
            .encode(&mut wire)?;
            let (mut stdout, mut reader) = tokio::io::duplex(2 * n);
            let mut input = receive::Input::new(2 * n)?;
            let mut cx = Context::from_waker(Waker::noop());

            stdout.write_all(&wire[..1]).await?;
            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            let deadline = input.deadline().ok_or("missing first-byte deadline")?;
            stdout.write_all(&wire[1..n - 1]).await?;
            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            assert_eq!(input.deadline(), Some(deadline));
            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            assert_eq!(input.deadline(), Some(deadline));
            stdout.write_all(&wire[n - 1..n]).await?;
            let Poll::Ready(receive::Event::Packet(first)) =
                input.poll_read(&mut cx, &mut reader, &epoch, lifetime)
            else {
                return Err("missing complete helper packet".into());
            };
            assert_eq!(first.bytes(), raw);
            assert_eq!(first.native_bytes(), &wire[HEADER..n]);
            assert_eq!(input.deadline(), None);
            let address = first.native_bytes().as_ptr();

            wire[PACKET_PREFIX + 7] = 63;
            stdout.write_all(&wire[..n]).await?;
            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            assert_eq!(input.read_bytes(), n as u64);
            assert_eq!(first.bytes(), raw);
            drop(first);

            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            let Poll::Ready(receive::Event::Packet(second)) =
                input.poll_read(&mut cx, &mut reader, &epoch, lifetime)
            else {
                return Err("missing queued helper packet after credit was released".into());
            };
            assert_eq!(second.native_bytes().as_ptr(), address);
            assert_eq!(input.read_bytes(), (2 * n) as u64);
            assert_eq!(input.retire(), 0);
            assert_eq!(second.native_bytes(), &wire[HEADER..n]);
            drop(second);
            assert!(
                input
                    .poll_read(&mut cx, &mut reader, &epoch, lifetime)
                    .is_pending()
            );
            Ok(())
        })
}

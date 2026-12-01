//! One controlled datagram-FD ownership model. It is not a real TUN qualification.
use super::*;
use gnunet_wire::official::FrameBuffer;
use std::{
    cell::Cell,
    error::Error,
    io,
    os::unix::net::UnixDatagram,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use tokio::time::Instant;
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "A controlled descriptor proves registration refusal preserves its owner and queued teardown admits no packet"
)]
fn refused_registration_keeps_the_original_source() -> Result<(), Box<dyn Error>> {
    let (left, right) = UnixDatagram::pair()?;
    right.set_nonblocking(true)?;
    let handle = DeviceHandle::from_fd(left.into());
    platform::nonblocking(handle.fd()?)?;
    let owned = OwnedTun {
        handle: Some(handle),
        info: Info {
            name: "registration-model".to_owned(),
            index: 0,
            mode: Mode::Utun,
        },
        limits: Limits { packet_bytes: 1400 },
        epoch: Epoch(Rc::new(Stamp {
            alive: Cell::new(true),
            route_table: None,
        })),
        next_effect: 0,
    };
    let original = owned.epoch();
    let refusal = match AsyncTun::try_new(owned) {
        Err(refusal) => refusal,
        Ok(_) => {
            return Err("registration without an entered runtime unexpectedly succeeded".into());
        }
    };
    let (owned, _actual) = refusal.into_parts();
    assert_eq!(owned.epoch(), original);
    assert!(original.current());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut tun = AsyncTun::try_new(owned)?;
            let until = Instant::now() + Duration::from_secs(1);
            let mut raw = [0; 40];
            raw[0] = 0x60;
            raw[6] = 59;
            raw[7] = 64;
            let mut original_packet = FrameBuffer::copy_from(&raw, tun.write_headroom())?;
            let queued = tun.queue_input(original_packet.input(), until)?;
            assert!(original_packet.is_empty());
            let mut refused = FrameBuffer::copy_from(&raw, tun.write_headroom())?;
            let address = refused.as_ptr();
            assert_eq!(
                tun.queue_input(refused.input(), until)
                    .err()
                    .map(|e| e.kind()),
                Some(std::io::ErrorKind::WouldBlock)
            );
            assert_eq!(refused.as_ptr(), address);
            assert_eq!(refused.bytes(), raw);
            let mut bytes = [0; 64];
            assert_eq!(
                right.recv(&mut bytes).err().map(|e| e.kind()),
                Some(std::io::ErrorKind::WouldBlock)
            );
            let loss = tun.close();
            assert_eq!(loss.pending, Some(queued));
            assert_eq!(loss.epoch, original);
            assert!(!original.current());
            assert!(matches!(
                tun.poll_write(&mut std::task::Context::from_waker(std::task::Waker::noop())),
                std::task::Poll::Ready(WriteEvent::Closed)
            ));
            Ok::<(), Box<dyn Error>>(())
        })
}
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Checks controlled packet boundaries, buffer ownership and cancellation without a TUN device"
)]
fn controlled_fd_preserves_packet_owner_without_claiming_tun() -> Result<(), Box<dyn Error>> {
    struct WakeFlag(AtomicBool);
    impl Wake for WakeFlag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    const MAXIMUM: u16 = 1400;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let (left, right) = UnixDatagram::pair()?;
            right.set_nonblocking(true)?;
            let info = Info { name: "controlled-model".to_owned(), index: 0, mode: Mode::Utun };
            // Public adoption still requires actual kernel device evidence.
            let handle = DeviceHandle::from_fd(left.into());
            platform::nonblocking(handle.fd()?)?;
            let owned = OwnedTun {
                handle: Some(handle),
                info,
                limits: Limits { packet_bytes: usize::from(MAXIMUM) },
                epoch: Epoch(Rc::new(Stamp { alive: Cell::new(true), route_table: None })),
                next_effect: 0,
            };
            let mut tun = AsyncTun::new(owned)?;
            let original = tun.epoch();
            let until = Instant::now() + Duration::from_secs(1);
            let mut raw = [0; 40];
            raw[0] = 0x60;
            raw[6] = 59;
            raw[7] = 64;
            let mut body = FrameBuffer::copy_from(&raw, tun.write_headroom())?;
            let id = tun.queue_input(body.input(), until)?;
            assert!(body.is_empty());
            drop(tun.write(until));
            assert!(matches!(tun.write(until).await, WriteEvent::Written { write, raw_bytes: 40 } if write == id));
            let mut native = [0; 64];
            let n = right.recv(&mut native)?;
            assert_eq!(&native[..4], &[0, 0, 0, 30]);
            assert_eq!(&native[4..n], &raw);

            // A maximum-size valid header plus one extra byte must be rejected,
            // even when the descriptor truncates to the supplied read extent.
            let mut oversized = [0; MAXIMUM as usize + 6];
            oversized[..n].copy_from_slice(&native[..n]);
            oversized[8..10].copy_from_slice(&(MAXIMUM - 40).to_be_bytes());
            assert_eq!(right.send(&oversized)?, oversized.len());
            assert!(matches!(tun.read(until).await, ReadEvent::Rejected(PacketError::TooLarge)));

            assert_eq!(right.send(&native[..n])?, n);
            let ReadEvent::Packet(first) = tun.read(until).await else {
                return Err("controlled packet observation missing".into());
            };
            assert_eq!(first.epoch(), &original);
            assert_eq!(first.version(), Version::V6);
            assert_eq!(first.bytes(), &raw);
            assert_eq!(first.native_bytes(), &native[..n]);
            let address = first.native_bytes().as_ptr();

            native[11] = 63;
            assert_eq!(right.send(&native[..n])?, n);
            let flag = Arc::new(WakeFlag(AtomicBool::new(false)));
            let waker = Waker::from(Arc::clone(&flag));
            let mut cx = Context::from_waker(&waker);
            assert!(tun.poll_read(&mut cx).is_pending());
            let id = tun.queue(&raw, until)?;
            assert!(matches!(tun.write(until).await, WriteEvent::Written { write, .. } if write == id));
            let mut submitted = [0; 64];
            let written = right.recv(&mut submitted)?;
            assert_eq!(&submitted[..4], &[0, 0, 0, 30]);
            assert_eq!(&submitted[4..written], &raw);
            assert_eq!(first.bytes(), &raw);
            drop(first);
            assert!(flag.0.swap(false, Ordering::Relaxed));

            let ReadEvent::Packet(second) = tun.read(until).await else {
                return Err("second controlled packet observation missing".into());
            };
            assert_eq!(second.native_bytes().as_ptr(), address);
            assert_eq!(second.native_bytes(), &native[..n]);
            let owned = second.try_into_owned()?;
            assert_eq!(owned.bytes(), &native[4..n]);
            assert_ne!(owned.native_bytes().as_ptr(), address);

            assert_eq!(right.send(&native[..n])?, n);
            let ReadEvent::Packet(held) = tun.read(until).await else {
                return Err("third controlled packet observation missing".into());
            };
            assert_eq!(held.native_bytes().as_ptr(), address);
            assert!(tun.poll_read(&mut cx).is_pending());

            let cancelled = tun.queue(&raw, until)?;
            assert!(matches!(tun.cancel(&cancelled)?, WriteEvent::Unsent { write, reason: Unsent::Cancelled } if write == cancelled));
            let mut ipv4 = [0; 20];
            ipv4[0] = 0x45;
            ipv4[3] = 20;
            let replacement = tun.queue(&ipv4, until)?;
            assert!(tun.cancel(&cancelled).is_err());
            assert!(matches!(tun.write(until).await, WriteEvent::Written { write, raw_bytes: 20 } if write == replacement));
            let written = right.recv(&mut submitted)?;
            assert_eq!(&submitted[..4], &[0, 0, 0, 2]);
            assert_eq!(&submitted[4..written], &ipv4);
            assert_eq!(right.recv(&mut submitted).err().map(|e| e.kind()), Some(io::ErrorKind::WouldBlock));
            let effect = tun.plan(Action::Route {
                add: true,
                destination: std::net::Ipv6Addr::LOCALHOST.into(),
                prefix: 128,
                gateway: None,
            }, until)?;
            let loss = tun.close();
            assert!(flag.0.load(Ordering::Relaxed));
            assert!(loss.close_error.is_none());
            assert!(!original.current());
            assert_eq!(held.epoch(), &original);
            assert_eq!(held.native_bytes(), &native[..n]);
            assert_eq!(held.bytes(), owned.bytes());
            drop(held);
            assert!(matches!(tun.poll_read(&mut cx), Poll::Ready(ReadEvent::Closed)));
            let report = effect.report(Err(io::Error::from_raw_os_error(libc::EPERM)));
            assert_eq!(report.timing, Timing::SourceRetired);
            assert_eq!(report.outcome.err().and_then(|e| e.raw_os_error()), Some(libc::EPERM));
            assert!(OwnedTun::from_fd(right.into(), Limits::default()).is_err());
            Ok::<(), Box<dyn Error>>(())
        })
}

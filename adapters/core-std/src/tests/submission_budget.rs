//! The plaintext budget follows the allocation through admission and retirement.

use super::*;
use gnunet_wire::official::{FrameBuffer, core::SEND_PREFIX};

#[test]
fn submission_moves_backing_when_it_fits_and_compacts_when_it_does_not() -> Result<(), Error> {
    let body_len = u16::try_from(MESSAGE.len()).map_err(|_| Error::Overflow)?;
    for compact in [false, true] {
        let mut wire = FrameBuffer::zeroed(SEND_PREFIX + MESSAGE.len(), 0)?;
        Request::Send {
            peer: REMOTE,
            messages: &MESSAGE,
            priority: 1,
            deadline: 0,
        }
        .encode(&mut wire)?;
        let original = wire[SEND_PREFIX..].as_ptr();
        let limits = Limits {
            max_reserved_bytes: if compact {
                MESSAGE.len()
            } else {
                wire.retained_bytes()
            },
            ..Limits::default()
        };
        let mut apps = Applications::new(LOCAL, PeerClass::SERVER, ClassOrder::Little, limits);
        init(&mut apps, 1, 0, &[])?;
        for peer in [REMOTE, OTHER] {
            connected(&mut apps, peer);
        }
        drop(outputs(&mut apps, 1));
        request(&mut apps, 1, REMOTE, body_len, 1)?;
        drop(apps.take_output(1).ok_or(Error::NotReady)?);

        assert_eq!(apps.request(1, wire.input())?, Dispatch::Handled);
        let submission = apps.find_submission(|_| true).ok_or(Error::NotReady)?;
        let body = apps.submission(submission).ok_or(Error::NotReady)?.messages;
        assert_eq!(body.bytes(), MESSAGE);
        assert_eq!(body.bytes().as_ptr() == original, !compact);
        assert_eq!(wire.is_empty(), !compact);

        request(&mut apps, 1, OTHER, body_len, 2)?;
        assert!(apps.take_output(1).is_none());
        if compact {
            let released = apps.take_submission(submission).ok_or(Error::NotReady)?;
            assert_eq!(released.retained_bytes(), MESSAGE.len());
        } else {
            apps.remove_peer(REMOTE);
            let disconnected = apps.take_output(1).ok_or(Error::NotReady)?;
            assert_eq!(
                Response::decode(disconnected.bytes(), ClassOrder::Little)?,
                Response::Disconnected(REMOTE)
            );
        }
        apps.solicit();
        let ready = apps.take_output(1).ok_or(Error::NotReady)?;
        assert!(matches!(
            Response::decode(ready.bytes(), ClassOrder::Little)?,
            Response::SendReady { peer: OTHER, request_id: 2, size } if size == body_len
        ));
    }
    Ok(())
}

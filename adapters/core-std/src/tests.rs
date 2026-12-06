//! Behavioral regressions over the actual service owner, without C credit.
#[path = "more_tests.rs"]
mod more_tests;
mod peer_admission;
#[path = "review_generation_credit.rs"]
mod review_generation_credit;
#[path = "review_late_credit.rs"]
mod review_late_credit;
mod submission_budget;
use super::*;
use crate::application::{Dispatch, PeerState, SendAccess};
use gnunet_service_runtime::framing::{Class, FrameStorage};
use gnunet_wire::official::MessageSequence;
use gnunet_wire::official::core::{
    Direction, FULL_INBOUND, FULL_OUTBOUND, HEADER_INBOUND, HEADER_OUTBOUND, KxState, MessageTypes,
    Request, Response, Traffic,
};
const LOCAL: PeerId = PeerId([17; 32]);
const REMOTE: PeerId = PeerId([34; 32]);
const OTHER: PeerId = PeerId([51; 32]);
const MESSAGE: [u8; 8] = [0, 8, 0, 0, 1, 2, 3, 4];
fn apps() -> Applications {
    Applications::new(
        LOCAL,
        PeerClass::SERVER,
        ClassOrder::Little,
        Limits::default(),
    )
}
pub(super) fn command(a: &mut Applications, id: u64, r: Request<'_>) -> Result<(), Error> {
    let mut b = vec![0; 65535];
    let n = r.encode(&mut b)?;
    match a.request(id, b[..n].into())? {
        Dispatch::Handled => Ok(()),
        Dispatch::Unknown => Err(Error::Unsupported),
    }
}
fn init(a: &mut Applications, id: u64, options: u32, types: &[u16]) -> Result<(), Error> {
    a.attach(id, Waker::noop().clone())?;
    command(
        a,
        id,
        Request::Init {
            options,
            types: MessageTypes::new(types),
        },
    )?;
    drop(a.take_output(id));
    Ok(())
}
pub(super) fn connected(a: &mut Applications, id: PeerId) {
    set_access(a, id, SendAccess::Ready);
}
fn set_access(a: &mut Applications, id: PeerId, access: SendAccess) {
    a.set_peer(
        id,
        PeerState {
            class: PeerClass::MOBILE,
            state: KxState(7),
            timeout: 123456,
            access,
        },
    );
}
pub(super) fn request(
    a: &mut Applications,
    id: u64,
    peer: PeerId,
    size: u16,
    request_id: u16,
) -> Result<(), Error> {
    command(
        a,
        id,
        Request::SendRequest {
            peer,
            size,
            request_id,
            priority: 0,
            deadline: 0,
        },
    )
}
pub(super) fn send(
    a: &mut Applications,
    id: u64,
    peer: PeerId,
    messages: &[u8],
) -> Result<(), Error> {
    command(
        a,
        id,
        Request::Send {
            peer,
            messages,
            priority: 1,
            deadline: 0,
        },
    )
}
fn outputs(a: &mut Applications, id: u64) -> Vec<FrameStorage> {
    let mut all = Vec::new();
    while let Some(frame) = a.take_output(id) {
        all.push(frame);
    }
    all
}

#[test]
fn legal_disconnect_barrier_and_old_partial_send_do_not_authorize_new_request() -> Result<(), Error>
{
    let mut a = apps();
    init(&mut a, 1, 0, &[0])?;
    connected(&mut a, REMOTE);
    drop(outputs(&mut a, 1));
    request(&mut a, 1, REMOTE, 8, 9)?;
    a.remove_peer(REMOTE);
    connected(&mut a, REMOTE);
    send(&mut a, 1, REMOTE, &MESSAGE)?; // old tail is discarded before new request arrives
    assert!(!a.has_pending(REMOTE));
    request(&mut a, 1, REMOTE, 8, 1)?;
    let all = outputs(&mut a, 1);
    assert_eq!(all.len(), 4);
    assert!(matches!(
        Response::decode(&all[0], ClassOrder::Little)?,
        Response::SendReady { request_id: 9, .. }
    ));
    assert_eq!(
        Response::decode(&all[1], ClassOrder::Little)?,
        Response::Disconnected(REMOTE)
    );
    assert!(matches!(
        Response::decode(&all[2], ClassOrder::Little)?,
        Response::Connected { peer: REMOTE, .. }
    ));
    assert!(matches!(
        Response::decode(&all[3], ClassOrder::Little)?,
        Response::SendReady { request_id: 1, .. }
    ));
    send(&mut a, 1, REMOTE, &MESSAGE)?;
    let pending = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    assert_eq!(
        a.submission(pending)
            .ok_or(Error::NotReady)?
            .messages
            .bytes(),
        MESSAGE
    );
    Ok(())
}
#[test]
fn self_loopback_preserves_per_message_direction_order_and_real_header_profiles()
-> Result<(), Error> {
    for (types, headers) in [(&[1][..], true), (&[][..], false)] {
        let mut a = apps();
        init(&mut a, 1, HEADER_INBOUND | HEADER_OUTBOUND, types)?;
        request(&mut a, 1, LOCAL, 16, 1)?;
        drop(outputs(&mut a, 1));
        let mut second = MESSAGE;
        second[3] = 2;
        second[7] = 0xac;
        let messages = [MESSAGE, second];
        let both = messages.concat();
        send(&mut a, 1, LOCAL, &both)?;
        let out = outputs(&mut a, 1);
        assert_eq!(out.len(), 4);
        for (i, frame) in out.iter().enumerate() {
            let Response::Traffic {
                direction,
                peer,
                traffic,
            } = Response::decode(frame, ClassOrder::Little)?
            else {
                return Err(Error::Malformed);
            };
            assert_eq!(peer, LOCAL);
            assert_eq!(
                direction,
                if i % 2 == 0 {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                }
            );
            let original = messages[i / 2];
            if headers || i % 2 == 0 {
                let Traffic::Header(header) = traffic else {
                    return Err(Error::Malformed);
                };
                assert_eq!(header.size(), original.len());
                assert_eq!(header.message_type().value(), u16::from(original[3]));
            } else {
                assert_eq!(traffic, Traffic::Full(&original));
            }
        }
    }
    let mut a = apps();
    init(&mut a, 1, FULL_OUTBOUND, &[0])?;
    request(&mut a, 1, LOCAL, 8, 1)?;
    drop(outputs(&mut a, 1));
    send(&mut a, 1, LOCAL, &MESSAGE)?;
    let all = outputs(&mut a, 1);
    assert_eq!(all.len(), 2);
    assert!(all.iter().all(|v| v.len() == 44));
    Ok(())
}

#[test]
fn single_loopback_transfers_the_receive_buffer_after_outbound_observation() -> Result<(), Error> {
    use gnunet_wire::official::{
        FrameBuffer, MessageHeader, MessageType,
        core::{SEND_PREFIX, TRAFFIC_PREFIX},
    };

    const MESSAGE_LEN: u16 = 8 * 1024;
    let mut message = [0x5a; MESSAGE_LEN as usize];
    MessageHeader::from_total_size(MessageType::new(42), message.len())?.encode(&mut message)?;

    let mut a = apps();
    init(&mut a, 1, FULL_OUTBOUND | FULL_INBOUND, &[])?;
    request(&mut a, 1, LOCAL, MESSAGE_LEN, 1)?;
    drop(a.take_output(1).ok_or(Error::NotReady)?);

    let mut input = FrameBuffer::zeroed(SEND_PREFIX + message.len(), 0)?;
    Request::Send {
        peer: LOCAL,
        priority: 1,
        deadline: 0,
        messages: &message,
    }
    .encode(input.bytes_mut())?;
    let original = input.bytes()[SEND_PREFIX..].as_ptr();
    assert_eq!(a.request(1, input.input())?, Dispatch::Handled);
    assert!(input.is_empty());
    for direction in [Direction::Outbound, Direction::Inbound] {
        let frame = a.take_output(1).ok_or(Error::NotReady)?;
        assert_eq!(
            Response::decode(frame.bytes(), ClassOrder::Little)?,
            Response::Traffic {
                direction,
                peer: LOCAL,
                traffic: Traffic::Full(&message)
            },
        );
        assert_eq!(
            frame.bytes()[TRAFFIC_PREFIX..].as_ptr() == original,
            direction == Direction::Inbound
        );
    }
    assert!(a.take_output(1).is_none());
    Ok(())
}

#[test]
fn canceled_replaced_request_releases_real_reservation_and_original_reply_ids() -> Result<(), Error>
{
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_peers: 1,
            max_reserved_bytes: 65535,
            ..Default::default()
        },
    );
    init(&mut a, 1, 0, &[0])?;
    init(&mut a, 2, 0, &[0])?;
    request(&mut a, 1, LOCAL, 40000, 8)?;
    request(&mut a, 2, LOCAL, 40000, 9)?;
    assert!(a.output(2).is_none());
    request(&mut a, 1, LOCAL, 4, 10)?;
    let own = outputs(&mut a, 1);
    assert_eq!(own.len(), 2);
    assert!(matches!(
        Response::decode(&own[0], ClassOrder::Little)?,
        Response::SendReady { request_id: 8, .. }
    ));
    assert!(matches!(
        Response::decode(&own[1], ClassOrder::Little)?,
        Response::SendReady { request_id: 10, .. }
    ));
    let peer = outputs(&mut a, 2);
    assert!(matches!(
        Response::decode(&peer[0], ClassOrder::Little)?,
        Response::SendReady { request_id: 9, .. }
    ));
    a.remove(1);
    a.remove(2);
    Ok(())
}

#[test]
fn output_room_retries_waiters_in_peer_order_using_the_latest_request_id() -> Result<(), Error> {
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_peers: 2,
            max_pending_frames: 1,
            ..Default::default()
        },
    );
    init(&mut a, 1, 0, &[1])?;
    connected(&mut a, REMOTE);
    request(&mut a, 1, REMOTE, 8, 1)?;
    request(&mut a, 1, LOCAL, 8, 2)?;
    request(&mut a, 1, REMOTE, 8, 3)?;
    assert_eq!(send(&mut a, 1, REMOTE, &MESSAGE), Err(Error::Malformed));
    a.solicit();
    let original = a.take_output(1).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&original, ClassOrder::Little)?,
        Response::Connected { peer: REMOTE, .. }
    ));
    assert!(a.output(1).is_none());

    for (peer, request_id) in [(LOCAL, 2), (REMOTE, 3)] {
        a.solicit();
        let reply = a.take_output(1).ok_or(Error::NotReady)?;
        assert_eq!(
            Response::decode(&reply, ClassOrder::Little)?,
            Response::SendReady {
                peer,
                request_id,
                size: 8,
            }
        );
    }
    a.solicit();
    assert!(a.output(1).is_none());
    Ok(())
}

#[test]
fn connection_retirement_retries_affordable_waiters_without_another_request() -> Result<(), Error> {
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_reserved_bytes: 8,
            ..Default::default()
        },
    );
    for client in 1..=3 {
        init(&mut a, client, 0, &[1])?;
    }
    request(&mut a, 1, LOCAL, 8, 1)?;
    drop(a.take_output(1).ok_or(Error::NotReady)?);
    request(&mut a, 2, LOCAL, 16, 2)?;
    request(&mut a, 3, LOCAL, 8, 3)?;
    assert!(a.output(3).is_none());

    a.remove(1);
    a.solicit();
    assert!(a.output(2).is_none());
    let reply = a.take_output(3).ok_or(Error::NotReady)?;
    assert_eq!(
        Response::decode(&reply, ClassOrder::Little)?,
        Response::SendReady {
            peer: LOCAL,
            request_id: 3,
            size: 8,
        }
    );
    Ok(())
}

#[test]
fn send_ready_keeps_client_and_peer_order_as_capacity_and_requests_change() -> Result<(), Error> {
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 2,
            max_reserved_bytes: 16,
            ..Default::default()
        },
    );
    for id in 1..=9 {
        init(&mut a, id, 0, &[1])?;
    }
    connected(&mut a, REMOTE);
    connected(&mut a, OTHER);
    for id in 2..=9 {
        drop(outputs(&mut a, id));
    }
    request(&mut a, 9, LOCAL, 16, 90)?;

    // The first client has no room. Later clients register out of order, and
    // the third replaces an older claim while the shared budget is exhausted.
    request(&mut a, 4, LOCAL, 4, 40)?;
    request(&mut a, 3, LOCAL, 16, 30)?;
    request(&mut a, 2, REMOTE, 8, 21)?;
    request(&mut a, 2, LOCAL, 8, 20)?;
    request(&mut a, 1, LOCAL, 8, 10)?;
    request(&mut a, 3, LOCAL, 8, 31)?;

    a.remove(9);
    a.solicit();
    for (peer, request_id) in [(LOCAL, 20), (REMOTE, 21)] {
        let reply = a.take_output(2).ok_or(Error::NotReady)?;
        assert_eq!(
            Response::decode(&reply, ClassOrder::Little)?,
            Response::SendReady {
                peer,
                request_id,
                size: 8
            },
        );
    }
    assert!(a.output(3).is_none());
    assert!(a.output(4).is_none());

    drop(a.take_output(1).ok_or(Error::NotReady)?);
    send(&mut a, 2, LOCAL, &MESSAGE)?;
    let connected = a.take_output(1).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&connected, ClassOrder::Little)?,
        Response::Connected { peer: OTHER, .. }
    ));
    let reply = a.take_output(1).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&reply, ClassOrder::Little)?,
        Response::SendReady { request_id: 10, .. }
    ));
    assert!(a.output(3).is_none());

    send(&mut a, 1, LOCAL, &MESSAGE)?;
    let reply = a.take_output(3).ok_or(Error::NotReady)?;
    assert_eq!(
        Response::decode(&reply, ClassOrder::Little)?,
        Response::SendReady {
            peer: LOCAL,
            request_id: 31,
            size: 8
        },
    );
    assert!(a.output(4).is_none());
    Ok(())
}

#[test]
fn bounded_notifications_retain_their_real_size_and_slow_clients_retire() -> Result<(), Error> {
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 1,
            ..Default::default()
        },
    );
    init(&mut a, 1, 0, &[0])?;
    connected(&mut a, REMOTE);
    let frame = a.take_output(1).ok_or(Error::NotReady)?;
    assert_eq!(frame.len(), 44);
    assert_eq!(frame.retained_bytes(), 44);
    connected(&mut a, OTHER);
    a.remove_peer(OTHER);
    assert!(!a.alive(1));
    Ok(())
}

#[test]
fn traffic_fanout_shares_each_wire_view_and_retires_only_the_saturated_client() -> Result<(), Error>
{
    const SLOW: u64 = 1;
    const FIRST_FULL: u64 = 2;
    const SECOND_FULL: u64 = 3;
    const FIRST_PREVIEW: u64 = 4;
    const SECOND_PREVIEW: u64 = 5;
    const UNINTERESTED: u64 = 6;
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 1,
            max_reserved_bytes: usize::from(u16::MAX),
            ..Default::default()
        },
    );
    init(&mut a, SLOW, FULL_INBOUND, &[1])?;
    init(&mut a, FIRST_FULL, FULL_INBOUND, &[1])?;
    init(&mut a, SECOND_FULL, HEADER_INBOUND, &[0])?; // Matching type takes precedence.
    init(&mut a, FIRST_PREVIEW, HEADER_INBOUND, &[1])?;
    init(&mut a, SECOND_PREVIEW, HEADER_INBOUND, &[1])?;
    init(&mut a, UNINTERESTED, 0, &[1])?;
    request(&mut a, SLOW, LOCAL, 40_000, 1)?;

    let messages = MessageSequence::decode(&MESSAGE)?;
    a.traffic(Direction::Inbound, REMOTE, messages);
    assert!(!a.alive(SLOW));
    assert!(a.alive(UNINTERESTED));
    assert!(a.output(UNINTERESTED).is_none());
    let header = gnunet_wire::official::MessageHeader::decode(&MESSAGE)?;
    for (left, right, traffic, len) in [
        (FIRST_FULL, SECOND_FULL, Traffic::Full(&MESSAGE), 44),
        (FIRST_PREVIEW, SECOND_PREVIEW, Traffic::Header(header), 40),
    ] {
        let left = a.take_output(left).ok_or(Error::NotReady)?;
        let right = a.take_output(right).ok_or(Error::NotReady)?;
        assert!(matches!(left, FrameStorage::Shared(_)));
        assert!(std::ptr::eq(left.bytes(), right.bytes()));
        assert_eq!(left.len(), len);
        assert_eq!(
            Response::decode(&left, ClassOrder::Little)?,
            Response::Traffic {
                direction: Direction::Inbound,
                peer: REMOTE,
                traffic,
            }
        );
    }

    // The retired client released its reservation, and the only remaining full
    // subscriber needs no shared owner even though previews still fan out.
    request(&mut a, UNINTERESTED, LOCAL, 40_000, 2)?;
    let ready = a.take_output(UNINTERESTED).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&ready, ClassOrder::Little)?,
        Response::SendReady { request_id: 2, .. }
    ));
    a.remove(SECOND_FULL);
    a.traffic(Direction::Inbound, REMOTE, messages);
    assert!(matches!(
        a.take_output(FIRST_FULL),
        Some(FrameStorage::Unique(_))
    ));
    Ok(())
}

#[test]
fn accepted_outbound_reuses_the_single_body_and_compacts_for_a_tight_recipient() -> Result<(), Error>
{
    use gnunet_wire::official::{
        FrameBuffer, MessageHeader, MessageType,
        core::{SEND_PREFIX, TRAFFIC_PREFIX},
    };

    const SENDER: u64 = 1;
    const FIRST: u64 = 2;
    const TIGHT: u64 = 3;
    const LAST: u64 = 4;
    const PREVIEW: u64 = 5;
    let mut body = [0x5a; 2048];
    let header = MessageHeader::from_total_size(MessageType::new(42), body.len())?;
    header.encode(&mut body)?;
    let prior_len = TRAFFIC_PREFIX + MESSAGE.len();
    let limits = Limits {
        max_pending_bytes: TRAFFIC_PREFIX + body.len() + prior_len,
        ..Limits::default()
    };
    let mut a = Applications::new(LOCAL, PeerClass::SERVER, ClassOrder::Little, limits);
    for (id, options) in [
        (SENDER, 0),
        (FIRST, FULL_OUTBOUND),
        (TIGHT, FULL_OUTBOUND),
        (LAST, FULL_OUTBOUND),
        (PREVIEW, HEADER_OUTBOUND),
    ] {
        init(&mut a, id, options, &[])?;
    }
    connected(&mut a, REMOTE);
    for id in [SENDER, FIRST, TIGHT, LAST, PREVIEW] {
        drop(outputs(&mut a, id));
    }
    a.traffic(
        Direction::Outbound,
        REMOTE,
        MessageSequence::decode(&MESSAGE)?,
    );
    // Leave the prior wire frame queued only for TIGHT. Its remaining budget
    // fits the new notification but not the original SEND prefix.
    for id in [FIRST, LAST, PREVIEW] {
        drop(a.take_output(id).ok_or(Error::NotReady)?);
    }
    request(
        &mut a,
        SENDER,
        REMOTE,
        u16::try_from(body.len()).map_err(|_| Error::Overflow)?,
        1,
    )?;
    drop(a.take_output(SENDER).ok_or(Error::NotReady)?);
    let mut wire = FrameBuffer::zeroed(SEND_PREFIX + body.len(), 0)?;
    Request::Send {
        peer: REMOTE,
        priority: 1,
        messages: &body,
        deadline: 0,
    }
    .encode(wire.bytes_mut())?;
    let original = wire.bytes()[SEND_PREFIX..].as_ptr();
    a.request(SENDER, wire.input())?;
    assert!(wire.bytes().is_empty());
    let submission = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    let accepted = a.take_submission(submission).ok_or(Error::NotReady)?;
    a.sent(REMOTE, accepted);

    let first = a.take_output(FIRST).ok_or(Error::NotReady)?;
    let last = a.take_output(LAST).ok_or(Error::NotReady)?;
    assert!(matches!(first, FrameStorage::Shared(_)));
    assert_eq!(first.bytes()[TRAFFIC_PREFIX..].as_ptr(), original);
    assert!(std::ptr::eq(first.bytes(), last.bytes()));
    assert_eq!(first.retained_bytes(), SEND_PREFIX + body.len());
    assert_eq!(
        a.take_output(TIGHT).ok_or(Error::NotReady)?.len(),
        prior_len
    );
    let tight = a.take_output(TIGHT).ok_or(Error::NotReady)?;
    assert!(matches!(tight, FrameStorage::Unique(_)));
    assert_eq!(tight.retained_bytes(), tight.len());
    assert_ne!(tight.bytes()[TRAFFIC_PREFIX..].as_ptr(), original);
    assert_eq!(tight.bytes(), first.bytes());
    for (notification, traffic) in [
        (first, Traffic::Full(&body)),
        (
            a.take_output(PREVIEW).ok_or(Error::NotReady)?,
            Traffic::Header(header),
        ),
    ] {
        assert_eq!(
            Response::decode(&notification, ClassOrder::Little)?,
            Response::Traffic {
                direction: Direction::Outbound,
                peer: REMOTE,
                traffic
            },
        );
    }
    Ok(())
}

#[test]
fn traffic_routes_follow_message_kind_and_client_lifetime() -> Result<(), Error> {
    const BOTH: u64 = 7;
    const LATE: u64 = 2;
    const IDLE: u64 = 3;
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 1,
            ..Limits::default()
        },
    );
    init(&mut a, BOTH, HEADER_INBOUND | HEADER_OUTBOUND, &[1, 0, 1])?;
    init(&mut a, IDLE, 0, &[])?;

    let mut other = MESSAGE;
    other[3] = 2;
    let other = MessageSequence::decode(&other)?;
    let messages = MessageSequence::decode(&MESSAGE)?;
    a.traffic(Direction::Inbound, REMOTE, other);
    let preview = a.take_output(BOTH).ok_or(Error::NotReady)?;
    assert!(matches!(Response::decode(&preview, ClassOrder::Little)?,
        Response::Traffic { traffic: Traffic::Header(header), .. } if header.message_type().value() == 2));

    a.traffic(Direction::Inbound, REMOTE, messages);
    let original = a.take_output(BOTH).ok_or(Error::NotReady)?;
    assert!(matches!(Response::decode(&original, ClassOrder::Little)?,
        Response::Traffic { traffic: Traffic::Full(body), .. } if body == MESSAGE));
    assert!(matches!(original, FrameStorage::Unique(_)));

    // The last inbound kind already has a plan. A new matching application
    // joins that kind before the next dispatch and receives the same bytes.
    init(&mut a, LATE, 0, &[0])?;
    a.traffic(Direction::Inbound, REMOTE, messages);
    let late = a.take_output(LATE).ok_or(Error::NotReady)?;
    assert!(matches!(late, FrameStorage::Shared(_)));
    assert!(std::ptr::eq(
        late.bytes(),
        a.output(BOTH).ok_or(Error::NotReady)?
    ));

    // Outbound backpressure retires BOTH from its cached inbound plan too.
    a.traffic(Direction::Outbound, REMOTE, messages);
    assert!(!a.alive(BOTH));
    assert!(a.output(LATE).is_none());
    assert!(a.output(IDLE).is_none());
    a.traffic(Direction::Inbound, REMOTE, messages);
    assert!(matches!(a.take_output(LATE), Some(FrameStorage::Unique(_))));
    a.traffic(Direction::Inbound, REMOTE, other);
    assert!(a.output(LATE).is_none());
    assert!(a.output(IDLE).is_none());
    Ok(())
}

#[test]
fn backpressured_peer_does_not_block_other_peer_or_reorder_its_own_messages() -> Result<(), Error> {
    const SHORT_MESSAGE: [u8; 4] = [0, 4, 0, 0];
    let mut a = apps();
    let third = PeerId([68; 32]);
    init(&mut a, 1, 0, &[0])?;
    for peer in [REMOTE, OTHER, third] {
        connected(&mut a, peer);
    }
    drop(outputs(&mut a, 1));
    for (peer, n) in [(REMOTE, 1), (OTHER, 2), (REMOTE, 3), (OTHER, 4), (third, 5)] {
        request(&mut a, 1, peer, 8, n)?;
        command(
            &mut a,
            1,
            Request::Send {
                peer,
                priority: u32::from(n),
                deadline: 0,
                messages: if n == 3 || n == 5 {
                    &SHORT_MESSAGE
                } else {
                    &MESSAGE
                },
            },
        )?;
    }
    set_access(&mut a, REMOTE, SendAccess::Blocked);
    let ready = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    assert_eq!(
        (
            ready.peer,
            a.submission(ready).ok_or(Error::NotReady)?.priority
        ),
        (OTHER, 2)
    );
    assert_eq!(
        a.take_submission(ready).ok_or(Error::NotReady)?.bytes(),
        MESSAGE
    );
    set_access(&mut a, REMOTE, SendAccess::Ready);
    // Only the younger third peer fits. The shorter tail on REMOTE must wait.
    let fitting = a
        .find_submission(|bytes| bytes <= SHORT_MESSAGE.len())
        .ok_or(Error::NotReady)?;
    assert_eq!(fitting.peer, third);
    for (peer, priority) in [(REMOTE, 1), (REMOTE, 3), (OTHER, 4), (third, 5)] {
        let ready = a.find_submission(|_| true).ok_or(Error::NotReady)?;
        assert_eq!(
            (
                ready.peer,
                a.submission(ready).ok_or(Error::NotReady)?.priority
            ),
            (peer, priority)
        );
        drop(a.take_submission(ready).ok_or(Error::NotReady)?);
    }
    assert!(a.find_submission(|_| true).is_none());
    Ok(())
}

#[test]
fn full_submission_queue_keeps_original_send_reservation_until_peer_loss_frees_capacity()
-> Result<(), Error> {
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 2,
            max_reserved_bytes: 24,
            ..Default::default()
        },
    );
    init(&mut a, 1, 0, &[0])?;
    connected(&mut a, REMOTE);
    connected(&mut a, OTHER);
    drop(outputs(&mut a, 1));
    for id in 1..=2 {
        request(&mut a, 1, REMOTE, 8, id)?;
        drop(a.take_output(1).ok_or(Error::NotReady)?);
        send(&mut a, 1, REMOTE, &MESSAGE)?;
    }
    let retired = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    request(&mut a, 1, OTHER, 8, 3)?;
    drop(a.take_output(1).ok_or(Error::NotReady)?);
    assert_eq!(send(&mut a, 1, OTHER, &MESSAGE), Err(Error::WouldBlock));

    a.remove_peer(REMOTE);
    assert!(a.take_submission(retired).is_none());
    send(&mut a, 1, OTHER, &MESSAGE)?;
    let ready = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    assert_eq!(
        (
            ready.peer,
            a.submission(ready).ok_or(Error::NotReady)?.messages.bytes()
        ),
        (OTHER, MESSAGE.as_slice())
    );
    // Both retired bodies stopped charging the original byte budget.
    request(&mut a, 1, OTHER, 16, 4)?;
    let disconnected = a.take_output(1).ok_or(Error::NotReady)?;
    assert_eq!(
        Response::decode(&disconnected, ClassOrder::Little)?,
        Response::Disconnected(REMOTE)
    );
    let ready = a.take_output(1).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&ready, ClassOrder::Little)?,
        Response::SendReady {
            request_id: 4,
            size: 16,
            ..
        }
    ));
    Ok(())
}
#[test]
fn monitor_covers_unconfirmed_snapshot_and_continues_after_finished_marker() -> Result<(), Error> {
    let mut a = apps();
    let mut state = PeerState {
        class: PeerClass::UNKNOWN,
        state: KxState(2),
        timeout: u64::MAX,
        access: SendAccess::Unconfirmed,
    };
    a.set_peer(REMOTE, state);
    // Even with no monitors, a deadline refresh updates later snapshots.
    state.timeout = 900;
    a.set_peer(REMOTE, state);
    a.attach(1, Waker::noop().clone())?;
    command(&mut a, 1, Request::Monitor)?;
    let initial = outputs(&mut a, 1);
    assert_eq!(initial.len(), 2);
    assert!(matches!(
        Response::decode(&initial[0], ClassOrder::Little)?,
        Response::Monitor {
            state: gnunet_wire::official::core::KxState(2),
            peer: REMOTE,
            timeout: 900,
        }
    ));
    assert!(
        matches!(Response::decode(&initial[1],ClassOrder::Little)?,Response::Monitor {state:gnunet_wire::official::core::KxState(11),peer,timeout:u64::MAX} if peer==PeerId([0;32]))
    );
    connected(&mut a, REMOTE);
    a.remove_peer(REMOTE);
    let updates = outputs(&mut a, 1);
    assert_eq!(updates.len(), 2);
    assert!(matches!(
        Response::decode(&updates[1], ClassOrder::Little)?,
        Response::Monitor {
            state: gnunet_wire::official::core::KxState(10),
            ..
        }
    ));
    Ok(())
}

#[test]
fn deadline_updates_retire_only_the_saturated_monitor() -> Result<(), Error> {
    const APPLICATION: u64 = 2;
    const SLOW_MONITOR: u64 = 3;
    const MONITOR: u64 = 1;
    let mut a = Applications::new(
        LOCAL,
        PeerClass::UNKNOWN,
        ClassOrder::Little,
        Limits {
            max_pending_frames: 2,
            ..Limits::default()
        },
    );
    init(&mut a, APPLICATION, 0, &[])?;
    connected(&mut a, REMOTE);
    drop(a.take_output(APPLICATION));
    for id in [SLOW_MONITOR, MONITOR] {
        a.attach(id, Waker::noop().clone())?;
        command(&mut a, id, Request::Monitor)?;
    }
    drop(outputs(&mut a, MONITOR));
    set_access(&mut a, REMOTE, SendAccess::Blocked);
    set_access(&mut a, REMOTE, SendAccess::Ready);
    assert!(a.alive(SLOW_MONITOR));
    assert!(a.output(MONITOR).is_none());

    let mut state = PeerState {
        class: PeerClass::MOBILE,
        state: KxState(7),
        timeout: 125000,
        access: SendAccess::Ready,
    };
    a.set_peer(REMOTE, state);
    assert!(!a.alive(SLOW_MONITOR));
    assert!(a.alive(MONITOR));
    assert!(a.output(APPLICATION).is_none());
    let update = a.take_output(MONITOR).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&update, ClassOrder::Little)?,
        Response::Monitor {
            peer: REMOTE,
            timeout: 125000,
            ..
        }
    ));

    // Reusing a retired or removed ID as an application cannot inherit its
    // former monitor subscription.
    a.remove(MONITOR);
    for id in [SLOW_MONITOR, MONITOR] {
        init(&mut a, id, 0, &[])?;
        drop(a.take_output(id));
    }
    state.timeout = 126000;
    a.set_peer(REMOTE, state);
    for id in [SLOW_MONITOR, MONITOR, APPLICATION] {
        assert!(a.output(id).is_none());
    }
    a.remove_peer(REMOTE);
    for id in [SLOW_MONITOR, MONITOR, APPLICATION] {
        let disconnect = a.take_output(id).ok_or(Error::NotReady)?;
        assert_eq!(
            Response::decode(&disconnect, ClassOrder::Little)?,
            Response::Disconnected(REMOTE)
        );
    }
    Ok(())
}
#[test]
fn admitted_request_size_cannot_be_bypassed_and_known_invalid_init_is_not_unknown()
-> Result<(), Error> {
    let mut a = apps();
    init(&mut a, 1, 0, &[0])?;
    request(&mut a, 1, LOCAL, 4, 1)?;
    assert_eq!(send(&mut a, 1, LOCAL, &MESSAGE), Err(Error::Malformed));
    send(&mut a, 1, LOCAL, &[0, 4, 0, 0])?;
    assert_eq!(
        a.request(1, [0, 8, 0, 64, 0x80, 0, 0, 0].as_slice().into()),
        Err(Error::Unsupported),
    );
    assert_eq!(
        a.request(1, [0, 4, 0x7f, 0xff].as_slice().into()),
        Ok(Dispatch::Unknown),
    );
    Ok(())
}

use gnunet_service_runtime::clock::ClockSample;
use std::sync::Mutex;
use std::task::Waker;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
struct ClockState {
    now: u64,
    revision: u64,
    fail: bool,
    subscribed: bool,
    waker: Option<Waker>,
}
#[derive(Clone)]
struct ManualClock(Arc<Mutex<ClockState>>);
impl ManualClock {
    fn new(now: u64) -> Self {
        Self(Arc::new(Mutex::new(ClockState {
            now,
            revision: 0,
            fail: false,
            subscribed: false,
            waker: None,
        })))
    }
    fn change(&self, now: u64, fail: bool) -> Result<(), Error> {
        let wake = {
            let mut s = self.0.lock().map_err(|_| Error::Io)?;
            s.now = now;
            s.fail = fail;
            s.revision += 1;
            s.waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
        Ok(())
    }
    fn subscribed(&self) -> Result<bool, Error> {
        Ok(self.0.lock().map_err(|_| Error::Io)?.subscribed)
    }
}
impl RuntimeClock for ManualClock {
    fn sample(&self) -> Result<ClockSample, Error> {
        let s = self.0.lock().map_err(|_| Error::Io)?;
        if s.fail {
            return Err(Error::TimeUncertain);
        }
        Ok(ClockSample {
            now: gnunet_types::AbsoluteTime::from_micros(s.now),
            revision: s.revision,
        })
    }
    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Error> {
        let mut s = self.0.lock().map_err(|_| Error::Io)?;
        if s.subscribed {
            return Err(Error::Capacity);
        }
        s.subscribed = true;
        Ok(Box::new(ManualSubscription(self.clone())))
    }
}
struct ManualSubscription(ManualClock);
impl ClockSubscription for ManualSubscription {
    fn poll_changed(
        &mut self,
        cx: &mut Context<'_>,
        seen: u64,
    ) -> Poll<Result<ClockSample, Error>> {
        let mut s = match self.0.0.lock() {
            Ok(s) => s,
            Err(_) => return Poll::Ready(Err(Error::Io)),
        };
        if s.fail {
            return Poll::Ready(Err(Error::TimeUncertain));
        }
        if s.revision != seen {
            return Poll::Ready(Ok(ClockSample {
                now: gnunet_types::AbsoluteTime::from_micros(s.now),
                revision: s.revision,
            }));
        }
        s.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
impl Drop for ManualSubscription {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.0.lock() {
            s.subscribed = false;
            s.waker = None;
        }
    }
}
pub(super) fn endpoint() -> Result<Endpoint, Box<dyn std::error::Error>> {
    Ok(Endpoint::unix("/not-a-live-core-host-test-service".into())?)
}
use crate::test_support::pair;

#[tokio::test(flavor = "current_thread")]
async fn blocked_large_send_retries_original_receive_and_moves_it_into_the_submission()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_wire::official::core::{REMOTE_REQUEST_LIMIT, SEND_PREFIX};

    let body_bytes = u16::try_from(REMOTE_REQUEST_LIMIT)?;
    let limits = Limits {
        max_pending_frames: 1,
        ..Limits::default()
    };
    let mut a = Applications::new(LOCAL, PeerClass::SERVER, ClassOrder::Little, limits);
    init(&mut a, 1, 0, &[1])?;
    connected(&mut a, REMOTE);
    drop(a.take_output(1).ok_or(Error::NotReady)?);
    request(&mut a, 1, REMOTE, 8, 1)?;
    drop(a.take_output(1).ok_or(Error::NotReady)?);
    send(&mut a, 1, REMOTE, &MESSAGE)?;
    let head = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    request(&mut a, 1, REMOTE, body_bytes, 2)?;
    drop(a.take_output(1).ok_or(Error::NotReady)?);

    let mut messages = vec![0x5a; REMOTE_REQUEST_LIMIT];
    messages[..2].copy_from_slice(&body_bytes.to_be_bytes());
    assert_eq!(send(&mut a, 1, REMOTE, &messages), Err(Error::TooLarge));
    messages[..MESSAGE.len()].copy_from_slice(&MESSAGE);
    let tail = &mut messages[MESSAGE.len()..];
    let tail_len = u16::try_from(tail.len())?;
    tail[..2].copy_from_slice(&tail_len.to_be_bytes());

    let (connection, mut stream) = pair().await?;
    let mut link = Link::new_application(connection, limits)?;
    let mut wire = vec![0; SEND_PREFIX + messages.len()];
    Request::Send {
        peer: REMOTE,
        priority: 7,
        messages: &messages,
        deadline: 0,
    }
    .encode(&mut wire)?;
    let (written, read) = tokio::join!(stream.write_all(&wire), async {
        loop {
            if poll_fn(|cx| link.poll_rx(cx)).await? {
                return Ok::<_, std::io::Error>(());
            }
        }
    });
    written?;
    read?;
    let received = link.frame().ok_or(Error::NotReady)?;
    let original_body = received[SEND_PREFIX..].as_ptr();
    assert_eq!(received, wire);
    assert_eq!(
        link.with_frame_input(|input| a.request(1, input)),
        Some(Err(Error::WouldBlock))
    );
    assert_eq!(
        link.frame().ok_or(Error::NotReady)?[SEND_PREFIX..].as_ptr(),
        original_body
    );
    assert_eq!(link.frame(), Some(wire.as_slice()));

    drop(a.take_submission(head).ok_or(Error::NotReady)?);
    link.with_frame_input(|input| a.request(1, input))
        .ok_or(Error::NotReady)??;
    assert!(link.frame().is_none());
    let queued = a.find_submission(|_| true).ok_or(Error::NotReady)?;
    let plaintext = a.submission(queued).ok_or(Error::NotReady)?;
    assert_eq!((queued.peer, plaintext.priority), (REMOTE, 7));
    assert_eq!(plaintext.messages.bytes().as_ptr(), original_body);
    assert_eq!(plaintext.messages.bytes(), messages);
    let body = a.take_submission(queued).ok_or(Error::NotReady)?;
    assert_eq!(body.bytes().as_ptr(), original_body);
    Ok(())
}

pub(super) async fn frame(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut h = [0; 4];
    stream.read_exact(&mut h).await?;
    let size = usize::from(u16::from_be_bytes([h[0], h[1]]));
    if size < 4 {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; size];
    bytes[..4].copy_from_slice(&h);
    stream.read_exact(&mut bytes[4..]).await?;
    Ok(bytes)
}
pub(super) async fn alongside<T>(
    host: &mut Host<'_>,
    operation: impl Future<Output = Result<T, Box<dyn std::error::Error>>>,
) -> Result<T, Box<dyn std::error::Error>> {
    let mut operation = std::pin::pin!(operation);
    let mut drive = std::pin::pin!(host.drive(&[], |_| {}));
    tokio::time::timeout(
        Duration::from_secs(3),
        poll_fn(|cx| {
            if let Poll::Ready(v) = operation.as_mut().poll(cx) {
                return Poll::Ready(v);
            }
            match drive.as_mut().poll(cx) {
                Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                Poll::Ready(Ok(())) => Poll::Ready(Err("unexpected stopped host".into())),
                Poll::Pending => Poll::Pending,
            }
        }),
    )
    .await?
}
#[tokio::test(flavor = "current_thread")]
async fn actual_partial_app_frame_survives_canceled_drive_and_typed_loopback()
-> Result<(), Box<dyn std::error::Error>> {
    use gnunet_client::core::{CoreClient, Event, Instance, SendOutcome};
    let identity = Identity::from_seed([92; 32]);
    let mut host = Host::new(
        &identity,
        b"",
        PeerClass::SERVER,
        endpoint()?,
        Limits {
            io_slice_bytes: 1,
            ..Default::default()
        },
        ServiceOptions::default(),
    )?;
    let (connection, mut stream) = pair().await?;
    host.attach_client(connection)?;
    let mut instance = Instance::new();
    let mut client = CoreClient::<4, 4>::new(&mut instance, ClassOrder::Little, 0, &[0])?;
    let mut bytes = vec![0; 65535];
    let (epoch, n) = client.begin(&mut bytes)?;
    stream.write_all(&bytes[..2]).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(5), host.drive(&[], |_| {}))
            .await
            .is_err()
    );
    let expected = host.identity();
    alongside(&mut host,async {
        stream.write_all(&bytes[2..n]).await?;
        let first=frame(&mut stream).await?;let Event::Ready {local,..}=client.receive(epoch,&first)? else {return Err("expected actual init reply".into());};assert_eq!(local.identity(),expected);
        let (original,n)=client.request_send(local,1,0,MESSAGE.to_vec(),&mut bytes).map_err(|r|r.reason)?;
        for chunk in bytes[..n].chunks(2){stream.write_all(chunk).await?;}
        let ready=frame(&mut stream).await?;assert!(matches!(client.receive(epoch,&ready)?,Event::SendReady {..}));
        let prepared=client.prepare_payload(&original,&mut bytes)?;
        for chunk in prepared.bytes().chunks(3){stream.write_all(chunk).await?;client.payload_bytes_written(prepared.send(),chunk.len())?;}
        assert_eq!(client.finish(original).map_err(|r|r.reason)?.outcome,SendOutcome::Written);
        let received=frame(&mut stream).await?;
        assert!(matches!(client.receive(epoch,&received)?,Event::Traffic {traffic:Traffic::Full(v),..} if v==MESSAGE));Ok(())
    }).await?;
    assert_eq!(host.report().requests, 3);
    host.shutdown();
    assert_eq!(host.report().closed, 1);
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn canonical_clock_rollback_preserves_monitor_target_and_errors_are_not_forever()
-> Result<(), Box<dyn std::error::Error>> {
    let a = Identity::from_seed([53; 32]);
    let b = Identity::from_seed([54; 32]);
    let (identity, remote) = if gnunet_core::wire::is_initiator(
        a.public_key().as_bytes(),
        b.public_key().as_bytes(),
        WordOrder::Little,
    ) {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let clock = Arc::new(ManualClock::new(10_000_000));
    let mut host = Host::with_clock(
        identity,
        b"",
        PeerClass::UNKNOWN,
        endpoint()?,
        Limits::default(),
        ServiceOptions::default(),
        clock.clone(),
    )?;
    host.connect_now = false;
    host.retry_at = u64::MAX;
    let peer = PeerId(*remote.public_key().as_bytes());
    let mut bytes = [0; 40];
    tr::Response::Connected(tr::PeerId(peer.0)).encode(&mut bytes)?;
    host.transport_frame(&bytes, 10_000_000)?;
    host.maintenance(10_000_000)?;
    assert_eq!(host.peers[&peer].session.next_deadline(), 11_000_000);
    host.applications.attach(1, Waker::noop().clone())?;
    command(&mut host.applications, 1, Request::Monitor)?;
    let snapshot = outputs(&mut host.applications, 1);
    assert!(matches!(
        Response::decode(&snapshot[0], ClassOrder::Little)?,
        Response::Monitor {
            timeout: 11_000_000,
            ..
        }
    ));
    clock.change(9_000_000, false)?;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(host.poll(&mut cx, &[], &mut |_| {}).is_pending());
    assert_eq!(host.peers[&peer].session.next_deadline(), 11_000_000);
    assert!(host.applications.output(1).is_none());
    clock.change(11_000_000, false)?;
    assert!(host.poll(&mut cx, &[], &mut |_| {}).is_pending());
    assert_eq!(host.peers[&peer].session.next_deadline(), 13_000_000);
    let update = host.applications.take_output(1).ok_or(Error::NotReady)?;
    assert!(matches!(
        Response::decode(&update, ClassOrder::Little)?,
        Response::Monitor {
            timeout: 13_000_000,
            ..
        }
    ));
    clock.change(11_000_000, true)?;
    assert!(matches!(
        host.poll(&mut cx, &[], &mut |_| {}),
        Poll::Ready(Err(HostError::Clock(Error::TimeUncertain)))
    ));
    assert!(host.applications.output(1).is_none());
    assert!(clock.subscribed()?);
    host.shutdown();
    assert!(!clock.subscribed()?);
    Ok(())
}
#[tokio::test(flavor = "current_thread")]
async fn real_transport_fifo_reserves_receive_credit_when_data_capacity_is_full()
-> Result<(), Box<dyn std::error::Error>> {
    let (connection, mut stream) = pair().await?;
    let limits = Limits {
        max_pending_frames: 1,
        io_slice_bytes: 1,
        ..Limits::default()
    };
    let mut link = TransportLink::new(connection, limits, tr::PeerId(LOCAL.0))?;
    assert!(!link.capacity(tr::FIXED_LEN));
    let mut input = [0; 64];
    let received = tr::Response::Received {
        peer: tr::PeerId(REMOTE.0),
        message: &MESSAGE,
    };
    let n = received.encode(&mut input)?;
    stream.write_all(&input[..n]).await?;
    loop {
        if poll_fn(|cx| link.poll_rx(cx)).await? {
            break;
        }
    }
    link.consume_frame(|frame_bytes, io::TransportOutput { mut queue, credits }| {
        assert_eq!(frame_bytes, &input[..n]);
        assert_eq!(tr::Response::decode(frame_bytes)?, received);
        queue.reserve(tr::FIXED_LEN, Class::Reserved)?;
        let mut ack = credits.prepare()?;
        tr::Request::ReceiveContinue {
            peer: tr::PeerId(REMOTE.0),
            increase: 1,
        }
        .encode(ack.bytes_mut())?;
        queue
            .enqueue_owned(ack.freeze(), (), Class::Reserved)
            .map_err(|rejected| rejected.reason)
    })
    .ok_or(Error::NotReady)??;
    assert!(link.consume_frame(|_, _| ()).is_none());
    let read = async {
        let first = frame(&mut stream).await?;
        let second = frame(&mut stream).await?;
        Ok::<_, std::io::Error>((first, second))
    };
    let mut read = std::pin::pin!(read);
    let actual = tokio::time::timeout(
        Duration::from_secs(2),
        poll_fn(|cx| {
            if let Poll::Ready(v) = read.as_mut().poll(cx) {
                return Poll::Ready(v);
            }
            match link.poll_tx(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => cx.waker().wake_by_ref(),
                Poll::Pending => {}
            }
            Poll::Pending
        }),
    )
    .await??;
    assert!(matches!(
        tr::Request::decode(&actual.0)?,
        tr::Request::Start(_)
    ));
    assert!(matches!(
        tr::Request::decode(&actual.1)?,
        tr::Request::ReceiveContinue { increase: 1, .. }
    ));
    Ok(())
}

#[path = "framing_regression.rs"]
mod framing_regression;

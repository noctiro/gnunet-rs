//! Permission and settlement stay with original sources when other rows leave.

use super::*;

const B: PeerId = PeerId([6; 32]);
const C: PeerId = PeerId([7; 32]);

async fn next_action<'a, const P: usize, const S: usize>(
    client: &mut Client<'a, P, S>,
) -> Result<Progress<'a>, Failure> {
    loop {
        let progress = client.drive(None).await?;
        if !matches!(progress, Progress::Activity { .. }) {
            return Ok(progress);
        }
    }
}

async fn expect_request(stream: &mut UnixStream, expected: PeerId) -> Result<(u16, u16), Failure> {
    match Request::decode(&frame(stream).await?)? {
        Request::SendRequest {
            peer,
            request_id,
            size,
            ..
        } if peer == expected => Ok((request_id, size)),
        _ => Err("expected original send request".into()),
    }
}

#[test]
fn canceling_an_earlier_send_preserves_the_granted_and_terminal_sources() -> Result<(), Failure> {
    let profile = async {
        let (socket, listener) = Socket::new()?;
        let service = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await?;
            init(&mut stream).await?;
            for peer in [A, B, C] {
                response(
                    &mut stream,
                    Response::Connected {
                        peer,
                        class: PeerClass::ROUTER,
                    },
                )
                .await?;
            }
            expect_request(&mut stream, LOCAL).await?;
            let (permit, size) = expect_request(&mut stream, A).await?;
            expect_request(&mut stream, B).await?;
            let (reject, _) = expect_request(&mut stream, C).await?;
            response(
                &mut stream,
                Response::SendReady {
                    peer: A,
                    request_id: permit,
                    size,
                },
            )
            .await?;
            assert!(matches!(
                Request::decode(&frame(&mut stream).await?)?,
                Request::Send { peer: A, messages, .. } if messages == MSG
            ));
            response(
                &mut stream,
                Response::SendReady {
                    peer: C,
                    request_id: reject,
                    size: 0,
                },
            )
            .await?;
            assert_eq!(stream.read(&mut [0]).await?, 0);
            Ok::<_, Failure>(())
        });

        let mut identity = Instance::new();
        let mut client = Client::<4, 4>::new(
            &mut identity,
            socket.source(),
            ClassOrder::Little,
            0,
            &[0],
            Limits {
                sends: 4,
                ..Default::default()
            },
        )?;
        let local = ready(&mut client).await?;
        for id in [A, B, C] {
            assert!(matches!(
                next_action(&mut client).await?,
                Progress::Inbound { event: Inbound::Connected(peer), .. } if peer.identity() == id
            ));
        }
        let peers = [
            local,
            client.peer(A).ok_or("missing granted peer")?,
            client.peer(B).ok_or("missing earlier peer")?,
            client.peer(C).ok_or("missing rejected peer")?,
        ];
        let mut admitted = Vec::new();
        for peer in peers {
            let message = Message::copy_from(&MSG)?;
            let source = message.as_ref().as_ptr();
            let send = client
                .send(peer, 0, u64::MAX, message)
                .map_err(|r| r.reason)?;
            admitted.push((send, source));
        }
        assert!(matches!(
            next_action(&mut client).await?,
            Progress::Inbound { event: Inbound::SendReady { send, .. }, .. } if send == admitted[1].0
        ));
        let cancelled = client
            .cancel(admitted[0].0)?
            .ok_or("original request had no payload")?;
        assert_eq!(cancelled.source.as_ref().as_ptr(), admitted[0].1);
        assert_eq!(cancelled.outcome, SendOutcome::CancelledBeforePayload);
        assert!(matches!(
            next_action(&mut client).await?,
            Progress::Finished(finished)
                if finished.payload().send() == admitted[1].0 && finished.payload().complete()
                    && finished.completion().outcome == SendOutcome::Written
                    && finished.completion().source.as_ref().as_ptr() == admitted[1].1
        ));

        assert!(matches!(
            next_action(&mut client).await?,
            Progress::Inbound { event: Inbound::Rejected(send), .. } if send == admitted[3].0
        ));
        let cancelled = client
            .cancel(admitted[2].0)?
            .ok_or("earlier request had no payload")?;
        assert_eq!(cancelled.source.as_ref().as_ptr(), admitted[2].1);
        assert!(matches!(
            next_action(&mut client).await?,
            Progress::Finished(finished)
                if finished.payload().send() == admitted[3].0 && !finished.payload().exposed()
                    && finished.completion().outcome == SendOutcome::Rejected
                    && finished.completion().source.as_ref().as_ptr() == admitted[3].1
        ));
        assert_eq!(client.pending(), 0);
        assert_eq!(client.source_bytes(), 0);

        let first = client
            .send(peers[2], 0, u64::MAX, Message::copy_from(&MSG)?)
            .map_err(|r| r.reason)?;
        let second = client
            .send(local, 0, u64::MAX, Message::copy_from(&MSG)?)
            .map_err(|r| r.reason)?;
        assert_eq!(first.slot(), admitted[3].0.slot());
        assert!(matches!(
            client.cancel(admitted[3].0),
            Err(gnunet_core_client_host::Error::Protocol(
                gnunet_types::Error::Stale
            ))
        ));
        assert!(first.slot() > second.slot());
        assert!(matches!(client.close()?, Some(Progress::Lost { .. })));
        for expected in [first, second] {
            assert!(matches!(
                next_action(&mut client).await?,
                Progress::Finished(finished)
                    if finished.payload().send() == expected
                        && finished.completion().outcome == SendOutcome::ConnectionLost
            ));
        }
        assert!(matches!(
            next_action(&mut client).await?,
            Progress::PeerLost { .. }
        ));
        service.await??;
        Ok::<_, Failure>(())
    };
    runtime()?.block_on(async { tokio::time::timeout(Duration::from_secs(5), profile).await? })
}

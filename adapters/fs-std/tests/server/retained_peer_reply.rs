use super::{
    AbsoluteTime, AsyncWriteExt, BlockType, BoundListeners, Context, Control, ControlledStore,
    Directory, Duration, LocalListenerAccess, OwnedFrame, PeerRouter, Poll, ProtocolError, Rc,
    RefCell, Request, Response, Search, Stream, TestResult, frame, make_server_with_router, pure,
    read_frame, runtime, search, step, stopped, store_end, stored, with_server,
};
use gnunet_fs_host::server::{PeerProgress, ProviderFailure, RouteAdmission};
use gnunet_wire::official::fs::ClientPut;

enum Phase {
    Idle,
    Waiting(u64),
    Offered(u64),
    Ended,
}

struct EndingPeer {
    phase: Phase,
    reply: Rc<RefCell<Option<OwnedFrame>>>,
}

impl PeerRouter for EndingPeer {
    fn start(
        &mut self,
        serial: u64,
        _: Search<'_>,
        _: &[[u8; 64]],
    ) -> Result<RouteAdmission, ProviderFailure> {
        if !matches!(self.phase, Phase::Idle) {
            return Err(ProviderFailure::operation(ProtocolError::Conflict));
        }
        self.phase = Phase::Waiting(serial);
        Ok(RouteAdmission::Queued)
    }

    fn poll(
        &mut self,
        _: &mut Context<'_>,
        deliver: bool,
    ) -> Poll<Result<PeerProgress, ProviderFailure>> {
        match self.phase {
            Phase::Waiting(route) if deliver => {
                if let Some(frame) = self.reply.borrow_mut().take() {
                    self.phase = Phase::Offered(route);
                    return Poll::Ready(Ok(PeerProgress::Reply { route, frame }));
                }
            }
            Phase::Offered(route) if !deliver => {
                self.phase = Phase::Ended;
                return Poll::Ready(Ok(PeerProgress::Ended(route)));
            }
            _ => {}
        }
        Poll::Pending
    }

    fn cancel(&mut self, _: u64) -> Result<(), ProviderFailure> {
        Ok(())
    }

    fn close(&mut self) -> Result<(), ProviderFailure> {
        Ok(())
    }
}

#[test]
fn ended_peer_route_still_delivers_its_reply_after_socket_backpressure() -> TestResult {
    let directory = Directory::new()?;
    let config = directory.config()?;
    let block = include_bytes!("../../../../crates/gnunet-fs/tests/ublock_vectors/c-keyword.bin");
    let key = gnunet_crypto::hash512(&block[72..104]);
    let local_block = [0xa7; 192];
    let local_key = gnunet_crypto::hash512(&local_block);

    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"fs", LocalListenerAccess::Owner).await?;
        let listeners = bound.listeners();
        let mut instance = pure::Instance::new();
        let mut clients = [pure::ClientSlot::default(); 1];
        let mut queries = [const { pure::QuerySlot::lazy(2) }; 2];
        let protocol = pure::Service::new(
            &mut instance,
            &mut clients,
            &mut queries,
            pure::Limits::default(),
        )?;
        let store = Control::default();
        let pending = Rc::new(RefCell::new(None));
        let mut server = make_server_with_router(
            protocol,
            &directory,
            ControlledStore(store.clone()),
            EndingPeer {
                phase: Phase::Idle,
                reply: pending.clone(),
            },
            Duration::from_secs(3600),
        )?;
        let mut socket = Stream::connect(directory.socket()).await?;
        let request = Request::Search(Search {
            options: 0,
            block_type: BlockType::UBLOCK,
            anonymity: 0,
            target: [0; 32],
            query: key,
            seen: &[],
        });
        socket.write_all(&frame(request)?).await?;
        while store.starts().is_empty() {
            step(&mut server, &listeners).await?;
        }
        store.complete(store_end()?)?;
        while !matches!(server.peer_router().phase, Phase::Waiting(_)) {
            step(&mut server, &listeners).await?;
        }

        socket.write_all(&frame(search(local_key))?).await?;
        while store.starts().len() < 2 {
            step(&mut server, &listeners).await?;
        }
        store.complete(stored(&local_key, &local_block, 1, 1, u64::MAX)?)?;
        while server.report().local_results == 0 {
            step(&mut server, &listeners).await?;
        }
        // The one-frame native queue still holds the local result. The
        // provider reports Ended only once asked to poll without delivery.
        let response = Response::Put(ClientPut {
            block_type: BlockType::UBLOCK,
            expiration: AbsoluteTime::NEVER,
            last_transmission: AbsoluteTime::NEVER,
            num_transmissions: 0,
            respect_offered: 0,
            block,
        });
        let mut bytes = vec![0; response.encoded_len()?];
        response.encode(&mut bytes)?;
        *pending.borrow_mut() = Some(OwnedFrame::new(bytes));
        while !matches!(server.peer_router().phase, Phase::Ended) {
            step(&mut server, &listeners).await?;
        }
        assert_eq!(server.report().peer_results, 0);

        let first = with_server(&mut server, &listeners, read_frame(&mut socket)).await?;
        assert!(matches!(
            Response::decode(&first)?,
            Response::Put(put) if put.block == local_block
        ));
        let second = with_server(&mut server, &listeners, read_frame(&mut socket)).await?;
        assert!(matches!(
            Response::decode(&second)?,
            Response::Put(put) if put.block == block
        ));
        assert_eq!(server.report().peer_results, 1);
        drop(socket);
        stopped(&mut server).await
    })
}

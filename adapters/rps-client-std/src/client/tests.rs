use super::{ClientRequest, ClientResponse, Fault, Limits, Mode, ReadStep};
use gnunet_service_runtime::{connection::Connection, framing::Framed};
use std::{error::Error, future::poll_fn};
use tokio::{io::AsyncWriteExt, net::UnixStream, runtime::Builder};

#[test]
fn small_observations_move_the_receive_allocation() -> Result<(), Box<dyn Error>> {
    Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let peers = [[0x71; 32]];
            let view = ClientResponse::View {
                id: [0; 4],
                peers: &peers,
            };
            let stream = ClientResponse::Stream { peers: &peers };
            let limits = Limits::default();
            let request_bytes = ClientRequest::ViewRequest { updates: 1 }.encoded_len()?;
            let framing = limits.framing(request_bytes)?;

            for (mode, response) in [(Mode::View(1), view), (Mode::Stream, stream)] {
                let size = response.encoded_len()?;
                let mut bytes = vec![0; size];
                response.encode(&mut bytes, limits.reply_profile)?;
                let (input, mut peer) = UnixStream::pair()?;
                peer.write_all(&bytes).await?;
                drop(peer);

                let mut framed = Framed::<()>::with_receive_storage(
                    Connection::from_unix(input),
                    framing,
                    mode.receive_storage(),
                )?;
                while let ReadStep::Progress {
                    complete: false, ..
                } = poll_fn(|cx| framed.poll_read(cx)).await?
                {}
                let original = framed.frame().ok_or(Fault::NotReady)?.as_ptr();
                let owned = framed.try_take_frame(size)?.ok_or(Fault::NotReady)?;
                assert_eq!(owned.bytes(), bytes);
                assert_eq!(owned.as_ptr(), original);
            }
            Ok(())
        })
}

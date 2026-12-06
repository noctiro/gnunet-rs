use super::{Port, Reply, Worker};
use std::{future::poll_fn, io};
use tokio::{sync::mpsc, task::JoinHandle};

fn port(replies: mpsc::Receiver<Reply>, task: JoinHandle<io::Result<()>>) -> Port<'static> {
    Port {
        request: None,
        replies,
        active: None,
        worker: Some(Worker {
            task,
            #[cfg(feature = "sqlite")]
            stopping: None,
        }),
    }
}

#[test]
fn closing_keeps_buffered_failure_and_independent_cleanup_failure() -> io::Result<()> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let (output, replies) = mpsc::channel(1);
            output
                .try_send(Err(io::Error::other("query failed")))
                .map_err(io::Error::other)?;
            let task = tokio::spawn(async move {
                drop(output);
                Err(io::Error::other("join failed"))
            });
            let mut cache = port(replies, task);
            let result = poll_fn(|cx| cache.poll_close(cx)).await;
            assert!(matches!(result, Err(error) if
                error.to_string() == "query failed; cache cleanup: join failed"
            ));
            poll_fn(|cx| cache.poll_close(cx)).await
        })
}

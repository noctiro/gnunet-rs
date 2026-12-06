//! One blocking SQLite writer owns recovery, commits and retirement.

use super::{Failure, Settlement, Stopped, Worker};
use gnunet_namestore::Core;
use gnunet_namestore_storage::database::sqlite::{Error, Options};
use std::{future::poll_fn, sync::Arc};
use tokio::sync::oneshot;

pub(in super::super) async fn start(
    options: Options,
) -> Result<(Core, u64, Worker), Box<dyn std::error::Error>> {
    let (ready, recovered) = oneshot::channel();
    let mut worker = Worker::start(|mut mailbox| {
        tokio::task::spawn_blocking(move || {
            let mut owner = match options.recover() {
                Ok((inventory, owner)) => {
                    if ready.send(Ok((inventory, owner.generation()))).is_err() {
                        let generation = owner.generation();
                        return Settlement::default()
                            .finish(generation, owner.close().map_err(failure));
                    }
                    owner
                }
                Err(cause) => {
                    let _unobserved = ready.send(Err(cause));
                    return Stopped {
                        generation: 0,
                        completed: 0,
                        failure: None,
                    };
                }
            };
            let mut settlement = Settlement::default();
            while let Some(request) = mailbox.requests.blocking_recv() {
                let result = owner
                    .commit(request.generation, request.mutation)
                    .map_err(failure);
                let available = settlement.observe(&result);
                if mailbox.replies.blocking_send(result).is_err() || !available {
                    break;
                }
            }
            let generation = owner.generation();
            settlement.finish(generation, owner.close().map_err(failure))
        })
    });
    // Durable rows can cross the worker boundary. The inventory's runtime
    // authority domain is created and retained only on the service task.
    let result: Result<_, Box<dyn std::error::Error>> = async {
        let (inventory, generation) = recovered.await??;
        Ok((inventory.into_core()?, generation))
    }
    .await;
    match result {
        Ok((core, generation)) => Ok((core, generation, worker)),
        Err(cause) => {
            worker.request_stop();
            drop(poll_fn(|cx| worker.poll_join(cx)).await);
            Err(cause)
        }
    }
}

fn failure(cause: Error) -> Failure {
    Failure::Sqlite(Arc::new(cause))
}

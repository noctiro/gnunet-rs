//! One asynchronous PostgreSQL writer lease.

use super::{Failure, Settlement, Worker};
use gnunet_namestore_storage::database::postgres::Owner;

pub(in super::super) fn start(mut owner: Owner) -> Worker {
    Worker::start(|mut mailbox| {
        tokio::spawn(async move {
            let mut settlement = Settlement::default();
            while let Some(request) = mailbox.requests.recv().await {
                let result = owner
                    .commit(request.generation, request.mutation)
                    .await
                    .map_err(Failure::Postgres);
                let available = settlement.observe(&result);
                if mailbox.replies.send(result).await.is_err() || !available {
                    break;
                }
            }
            let generation = owner.generation();
            settlement.finish(generation, owner.close().await.map_err(Failure::Postgres))
        })
    })
}

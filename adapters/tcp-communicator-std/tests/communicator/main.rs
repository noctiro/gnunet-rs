//! TCP communicator integration tests over local service and peer connections.

mod driver;
#[path = "../support/history.rs"]
mod history;
mod manager;
mod recovery;
mod sessions;
#[path = "../../src/test_support.rs"]
mod stream;

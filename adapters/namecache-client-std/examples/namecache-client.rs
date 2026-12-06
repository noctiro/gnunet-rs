//! Official NAMECACHE comparison actor using the public Rust client.
#![cfg(any(unix, windows))]

use gnunet_namecache::Block;
use gnunet_namecache_client_host::{
    Client, EndpointSource, Instance, Limits, Outcome, Progress, clock::SystemClock,
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::namecache::{MAX_WIRE_BLOCK_BYTES, OK};
use std::{
    error::Error,
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

type Failure = Box<dyn Error>;
const OPERATION_LIMIT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy)]
enum Action {
    Seed,
    Hit,
    Delete,
    Miss,
}

impl Action {
    fn parse(mode: &str) -> Result<Self, Fault> {
        match mode {
            "seed" => Ok(Self::Seed),
            "hit" => Ok(Self::Hit),
            "delete" => Ok(Self::Delete),
            "miss" => Ok(Self::Miss),
            _ => Err(Fault::InvalidInput),
        }
    }
}

fn read_block(path: &Path) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(u64::try_from(MAX_WIRE_BLOCK_BYTES)? + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_WIRE_BLOCK_BYTES {
        return Err(Fault::TooLarge.into());
    }
    Ok(bytes)
}

async fn run(client: &mut Client<'_>, action: Action, block: Block<'_>) -> Result<(), Failure> {
    let query = block.query()?;
    let deadline = client
        .clock()
        .sample()?
        .now
        .as_micros()
        .checked_add(u64::try_from(OPERATION_LIMIT.as_micros())?)
        .ok_or(Fault::Overflow)?;
    let hard = Instant::now()
        .checked_add(OPERATION_LIMIT)
        .ok_or(Fault::Overflow)?;
    let pending = match action {
        Action::Seed => client.cache(block.as_bytes(), deadline)?,
        Action::Hit | Action::Miss => client.lookup(&query, deadline)?,
        Action::Delete => client.delete(&query, deadline)?,
    };
    loop {
        match client.drive(Some(hard)).await? {
            Progress::Completed(done) if done.operation == pending => {
                match (action, done.outcome) {
                    (Action::Seed, Outcome::Cache(OK))
                    | (Action::Delete, Outcome::Delete(OK))
                    | (Action::Miss, Outcome::Lookup(None)) => return Ok(()),
                    (Action::Hit, Outcome::Lookup(Some(found)))
                        if found.bytes() == block.as_bytes() =>
                    {
                        return Ok(());
                    }
                    _ => return Err(Fault::Conflict.into()),
                }
            }
            Progress::Completed(_) => return Err(Fault::StaleGeneration.into()),
            Progress::Lost { cause, .. } => {
                return Err(format!("original NAMECACHE source lost: {cause:?}").into());
            }
            Progress::ConnectRetry { error, .. } => return Err(error.into()),
            Progress::Unavailable(error) => return Err(error.into()),
            Progress::WaitDeadline | Progress::Closed => return Err(Fault::Deadline.into()),
            _ => {}
        }
    }
}

fn main() -> Result<(), Failure> {
    let mut args = std::env::args_os().skip(1);
    let (Some(socket), Some(mode), Some(file), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Err("usage: namecache-client <unix-socket> <seed|hit|delete|miss> BLOCK".into());
    };
    let socket = PathBuf::from(socket);
    if !socket.is_absolute() {
        return Err(Fault::InvalidInput.into());
    }
    let mode = mode.to_str().ok_or(Fault::InvalidInput)?;
    let action = Action::parse(mode)?;
    let bytes = read_block(Path::new(&file))?;
    let block = Block::decode(&bytes)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let instance = Instance::new();
            let mut client = Client::new(
                &instance,
                EndpointSource::unix_with_clock(socket, Arc::new(SystemClock)),
                Limits {
                    reconnect: false,
                    ..Limits::default()
                },
            )?;
            let result = run(&mut client, action, block).await;
            let _retired = client.close();
            result?;
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "PASS rust-namecache-client mode={mode}")?;
            stdout.flush()?;
            Ok(())
        })
}

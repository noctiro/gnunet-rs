//! Serialized blocking index operations. Original jobs survive canceled waits.
mod queue;
use super::Error;
use crate::index::{Index, OnDemand, ResolvedBlock};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{FrameBuffer, fs::Response};
pub(super) use queue::Pending;
use queue::{Queue, Refusal};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    thread,
};
use tokio::sync::oneshot;
type Answer<T> = Result<T, Arc<Error>>;
type Reply<T> = oneshot::Sender<Answer<T>>;

pub(super) struct ListEntry {
    pub(super) file_id: [u8; 64],
    pub(super) frame: OwnedFrame,
}

enum Job {
    CollectGarbage(Reply<()>),
    Register {
        file_id: [u8; 64],
        filename: Vec<u8>,
        device: u64,
        inode: u64,
        reply: Reply<()>,
    },
    Remove {
        file_id: [u8; 64],
        reply: Reply<()>,
    },
    Next {
        after: Option<[u8; 64]>,
        reply: Reply<Option<ListEntry>>,
    },
    Resolve {
        query: [u8; 64],
        record: OnDemand,
        headroom: usize,
        reply: Reply<ResolvedBlock>,
    },
}

fn index_error(error: crate::index::Error) -> Arc<Error> {
    Arc::new(Error::Index(Box::new(error)))
}

impl Job {
    fn run(self, index: &mut Index, stop: &AtomicBool) {
        match self {
            Self::CollectGarbage(reply) => finish(reply, stop, || {
                index.collect_garbage().map(|_| ()).map_err(index_error)
            }),
            Self::Register {
                file_id,
                filename,
                device,
                inode,
                reply,
            } => finish(reply, stop, || {
                let filename = gnunet_config::Configuration::default()
                    .expand_filename(&filename, &gnunet_config::ProcessEnvironment)
                    .map_err(|error| Arc::new(Error::Configuration(error)))?;
                index
                    .register_with(file_id, &filename, device, inode, |_| {
                        !stop.load(Ordering::Acquire)
                    })
                    .map(|_| ())
                    .map_err(index_error)
            }),
            Self::Remove { file_id, reply } => finish(reply, stop, || {
                index.remove(&file_id).map(|_| ()).map_err(index_error)
            }),
            Self::Next { after, reply } => finish(reply, stop, || {
                let Some(entry) = index.entry_after(after.as_ref()).map_err(index_error)? else {
                    return Ok(None);
                };
                let response = Response::IndexEntry {
                    file_id: entry.file_id,
                    filename: entry.filename,
                };
                let protocol_error = |error| Arc::new(Error::Protocol(error));
                let size = response.encoded_len().map_err(protocol_error)?;
                let mut frame = FrameBuffer::zeroed(size, 0).map_err(protocol_error)?;
                response.encode(&mut frame).map_err(protocol_error)?;
                Ok(Some(ListEntry {
                    file_id: entry.file_id,
                    frame: frame.freeze(),
                }))
            }),
            Self::Resolve {
                query,
                record,
                headroom,
                reply,
            } => finish(reply, stop, || {
                index
                    .resolve_owned(&query, record, headroom)
                    .map_err(index_error)
            }),
        }
    }
}

fn finish<T>(reply: Reply<T>, stop: &AtomicBool, run: impl FnOnce() -> Answer<T>) {
    let result = if stop.load(Ordering::Acquire) {
        Err(Arc::new(Error::Protocol(ProtocolError::Cancelled)))
    } else {
        run()
    };
    drop(reply.send(result));
}

/// Weak submission port into the one existing index owner's bounded queue.
/// Cloning this port never opens an Index/WAL or keeps a shut-down worker alive.
#[derive(Clone)]
pub struct IndexResolver {
    shared: Weak<Queue>,
}
/// One actually admitted readonly resolution, retained across canceled waits.
/// It holds no queue sender or admission permit. Dropping the wait leaves the
/// original queued job with its worker and cannot keep worker shutdown alive.
pub struct Resolution {
    result: Option<oneshot::Receiver<Answer<ResolvedBlock>>>,
}
impl IndexResolver {
    /// Admit a type6 descriptor to the one original index worker without waiting
    /// for queue capacity. Full is an explicit no-effect Capacity refusal.
    /// The original queued job verifies the ciphertext query before returning bytes.
    pub fn resolve(
        &self,
        query: [u8; 64],
        record: [u8; OnDemand::BYTES],
    ) -> Result<Resolution, Arc<Error>> {
        let record = OnDemand::decode(&record)
            .map_err(|_| index_error(crate::index::Error::MalformedRecord))?;
        self.resolve_with_headroom(query, record, 0)
    }

    pub(super) fn resolve_with_headroom(
        &self,
        query: [u8; 64],
        record: OnDemand,
        headroom: usize,
    ) -> Result<Resolution, Arc<Error>> {
        let shared = self
            .shared
            .upgrade()
            .ok_or_else(|| Arc::new(Error::WorkerGone))?;
        let receiver = shared
            .try_send(|reply| Job::Resolve {
                query,
                record,
                headroom,
                reply,
            })
            .map_err(|error| match error {
                Refusal::Full => Arc::new(Error::Protocol(ProtocolError::Capacity)),
                Refusal::Closed => Arc::new(Error::WorkerGone),
            })?;
        Ok(Resolution {
            result: Some(receiver),
        })
    }
}
impl Resolution {
    /// Drive the original queued resolution once; no job or file read is replayed.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Vec<u8>, Arc<Error>>> {
        self.poll_block(cx)
            .map_ok(|block| block.into_frame().into_bytes())
    }

    pub(super) fn poll_block(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<ResolvedBlock, Arc<Error>>> {
        let Some(receiver) = &mut self.result else {
            return Poll::Ready(Err(Arc::new(Error::Protocol(ProtocolError::Stale))));
        };
        match Pin::new(receiver).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.result = None;
                Poll::Ready(match result {
                    Ok(answer) => answer,
                    Err(_) => Err(Arc::new(Error::WorkerGone)),
                })
            }
        }
    }
}
pub(super) struct Worker {
    queue: Option<Arc<Queue>>,
    thread: Option<thread::JoinHandle<()>>,
    exited: oneshot::Receiver<()>,
    exit_observed: bool,
    wait: Option<Pin<Box<tokio::time::Sleep>>>,
    cancelled: Arc<AtomicBool>,
    joined: bool,
}
impl Worker {
    pub fn start(mut index: Index, capacity: usize) -> Result<Self, Arc<Error>> {
        if capacity == 0 || capacity > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(Arc::new(Error::Protocol(ProtocolError::InvalidInput)));
        }
        let (queue, mut receiver) = Queue::new(capacity);
        let (exited, exit) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let thread = thread::Builder::new()
            .name("gnunet-fs-index".to_owned())
            .spawn(move || {
                while let Some(job) = receiver.blocking_recv() {
                    job.run(&mut index, &stop);
                }
                drop(index);
                match exited.send(()) {
                    Ok(()) | Err(()) => {}
                }
            })
            .map_err(|e| Arc::new(Error::Io(e)))?;
        Ok(Self {
            queue: Some(queue),
            thread: Some(thread),
            exited: exit,
            exit_observed: false,
            wait: None,
            cancelled,
            joined: false,
        })
    }
    pub fn resolver(&self) -> Result<IndexResolver, Arc<Error>> {
        let shared = self
            .queue
            .as_ref()
            .ok_or_else(|| Arc::new(Error::WorkerGone))?;
        Ok(IndexResolver {
            shared: Arc::downgrade(shared),
        })
    }
    fn submit<T>(&self, make_job: impl FnOnce(Reply<T>) -> Job) -> Answer<Pending<T>> {
        let queue = self
            .queue
            .as_ref()
            .ok_or_else(|| Arc::new(Error::WorkerGone))?;
        Ok(Pending::new(queue, make_job))
    }
    pub(super) fn collect_garbage(&self) -> Answer<Pending<()>> {
        self.submit(Job::CollectGarbage)
    }
    pub(super) fn register(
        &self,
        file_id: [u8; 64],
        filename: Vec<u8>,
        device: u64,
        inode: u64,
    ) -> Answer<Pending<()>> {
        self.submit(|reply| Job::Register {
            file_id,
            filename,
            device,
            inode,
            reply,
        })
    }
    pub(super) fn remove(&self, file_id: [u8; 64]) -> Answer<Pending<()>> {
        self.submit(|reply| Job::Remove { file_id, reply })
    }
    pub(super) fn next(&self, after: Option<[u8; 64]>) -> Answer<Pending<Option<ListEntry>>> {
        self.submit(|reply| Job::Next { after, reply })
    }
    pub(super) fn resolve(
        &self,
        query: [u8; 64],
        record: OnDemand,
        headroom: usize,
    ) -> Answer<Pending<ResolvedBlock>> {
        self.submit(|reply| Job::Resolve {
            query,
            record,
            headroom,
            reply,
        })
    }
    pub async fn join(&mut self) -> Result<(), Arc<Error>> {
        // Weak external ports cannot admit more work after shutdown starts.
        self.close_admission();
        std::future::poll_fn(|cx| {
            if self.joined {
                return Poll::Ready(Ok(()));
            }
            let Some(handle) = &self.thread else {
                return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
            };
            if !handle.is_finished() {
                if !self.exit_observed {
                    if Pin::new(&mut self.exited).poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.exit_observed = true;
                }
                let wait = self.wait.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(std::time::Duration::from_millis(10)))
                });
                if wait.as_mut().poll(cx).is_ready() {
                    self.wait = None;
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
            let Some(handle) = self.thread.take() else {
                return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
            };
            let result = handle.join().map_err(|_| Arc::new(Error::WorkerPanicked));
            self.joined = true;
            Poll::Ready(result)
        })
        .await
    }
    pub fn quiesced(&self) -> bool {
        self.joined
    }
    fn close_admission(&mut self) {
        if let Some(queue) = self.queue.take() {
            queue.close();
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.close_admission();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpolled_external_resolution_does_not_keep_worker_or_index_alive()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = std::env::temp_dir().join(format!(
            "gnunet-index-resolver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        gnunet_native::filesystem::Directory::open(&std::env::temp_dir())?
            .create_private_directory(
                directory
                    .file_name()
                    .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?,
            )?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = runtime.block_on(async {
            let index = Index::open(&directory, Default::default())?;
            let mut worker = Worker::start(index, 2)?;
            let resolver = worker.resolver()?;
            let mut resolution = resolver.resolve([0; 64], [0; OnDemand::BYTES])?;
            let mut unissued = worker.next(None)?;
            // Keep both public handles alive without polling the admitted read.
            // Neither may hold a sender which prevents the original thread EOF.
            tokio::time::timeout(std::time::Duration::from_secs(2), worker.join()).await??;
            if !worker.quiesced() {
                return Err("index worker did not actually join".into());
            }
            match resolver.resolve([0; 64], [0; OnDemand::BYTES]) {
                Err(error) if matches!(error.as_ref(), Error::WorkerGone) => {}
                _ => return Err("weak resolver admitted work after worker shutdown".into()),
            }
            let refused = std::future::poll_fn(|cx| unissued.poll(cx)).await;
            if !matches!(refused, Err(error) if matches!(error.as_ref(), Error::WorkerGone)) {
                return Err("unissued local task survived original queue shutdown".into());
            }
            let original = std::future::poll_fn(|cx| resolution.poll(cx)).await;
            if !matches!(original, Err(error) if matches!(error.as_ref(), Error::Index(_))) {
                return Err("original invalid descriptor lost its actual index refusal".into());
            }
            let consumed = std::future::poll_fn(|cx| resolution.poll(cx)).await;
            if !matches!(consumed, Err(error) if matches!(error.as_ref(), Error::Protocol(ProtocolError::Stale))) {
                return Err("consumed resolution was polled as a new operation".into());
            }
            // The sole original WAL/Index has dropped despite live weak handles.
            drop(Index::open(&directory, Default::default())?);
            Ok::<(), Box<dyn std::error::Error>>(())
        });
        let cleanup = std::fs::remove_dir_all(&directory);
        result?;
        cleanup?;
        Ok(())
    }
}

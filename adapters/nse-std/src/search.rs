//! One native proof-search worker. The foreground retains the lease until completion.

use super::Error;
use gnunet_nse::{
    crypto::ProofBlock,
    owner::{CompletedWork, WorkBatch, WorkRequest},
};
use gnunet_types::Error as ProtocolError;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    task::{Context, Poll},
    thread::{self, JoinHandle},
};
use tokio::sync::mpsc as async_mpsc;

type Evaluation = Result<CompletedWork, ProtocolError>;

#[derive(Default)]
pub(super) struct Search<'i> {
    worker: Option<Worker<'i>>,
}

struct Worker<'i> {
    // Taking this closes the command stream and discards the retired lease.
    live: Option<Live<'i>>,
    results: async_mpsc::Receiver<Evaluation>,
    thread: JoinHandle<()>,
    cancelled: Arc<AtomicBool>,
}

struct Live<'i> {
    commands: SyncSender<WorkBatch>,
    phase: Phase<'i>,
}

#[derive(Default)]
enum Phase<'i> {
    #[default]
    Idle,
    InFlight(WorkRequest<'i>),
    Evaluated(Evaluated<'i>),
}

pub(super) struct Evaluated<'i> {
    pub(super) request: WorkRequest<'i>,
    pub(super) work: CompletedWork,
}

impl<'i> Search<'i> {
    pub(super) fn ready_for_work(&self) -> bool {
        self.worker.as_ref().is_none_or(|worker| {
            worker
                .live
                .as_ref()
                .is_some_and(|live| matches!(live.phase, Phase::Idle))
        })
    }

    pub(super) fn submit(&mut self, request: WorkRequest<'i>, batch: WorkBatch) -> io::Result<()> {
        let worker = match &mut self.worker {
            Some(worker) => worker,
            slot @ None => slot.insert(Worker::start()?),
        };
        let live = worker.live.as_mut().ok_or(io::ErrorKind::WouldBlock)?;
        if !matches!(live.phase, Phase::Idle) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        live.commands.try_send(batch).map_err(|error| match error {
            TrySendError::Full(_) => io::Error::from(io::ErrorKind::WouldBlock),
            TrySendError::Disconnected(_) => io::Error::from(io::ErrorKind::BrokenPipe),
        })?;
        live.phase = Phase::InFlight(request);
        Ok(())
    }

    /// Timestamp finished work before releasing its lease for application.
    pub(super) fn poll_result(
        &mut self,
        cx: &mut Context<'_>,
        completion_time: impl FnOnce() -> Result<u64, Error>,
    ) -> Poll<Result<(Evaluated<'i>, u64), Error>> {
        let Some(worker) = &mut self.worker else {
            return Poll::Pending;
        };
        let Some(live) = &mut worker.live else {
            return Poll::Pending;
        };
        let evaluated = match std::mem::take(&mut live.phase) {
            Phase::Idle => return Poll::Pending,
            Phase::InFlight(request) => match worker.results.poll_recv(cx) {
                Poll::Pending => {
                    live.phase = Phase::InFlight(request);
                    return Poll::Pending;
                }
                Poll::Ready(Some(result)) => Evaluated {
                    request,
                    work: result?,
                },
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::other(
                        "NSE proof search worker exited without a result",
                    )
                    .into()));
                }
            },
            Phase::Evaluated(evaluated) => evaluated,
        };
        Poll::Ready(match completion_time() {
            Ok(at) => Ok((evaluated, at)),
            Err(error) => {
                live.phase = Phase::Evaluated(evaluated);
                Err(error)
            }
        })
    }

    /// End the command stream immediately, even if the host will not be polled again.
    pub(super) fn retire(&mut self) {
        if let Some(worker) = &mut self.worker {
            worker.retire();
        }
    }

    /// Reap a retiring worker after it releases its scratch and result sender.
    pub(super) fn poll_retirement(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(worker) = self.worker.as_mut().filter(|worker| worker.live.is_none()) else {
            return Poll::Ready(Ok(()));
        };
        while std::task::ready!(worker.results.poll_recv(cx)).is_some() {
            // A result may have reached the channel before retirement. Its lease is gone.
        }
        Poll::Ready(self.stop())
    }

    pub(super) fn stop(&mut self) -> io::Result<()> {
        let Some(mut worker) = self.worker.take() else {
            return Ok(());
        };
        worker.retire();
        worker.results.close();
        worker
            .thread
            .join()
            .map_err(|_| io::Error::other("NSE proof search worker panicked"))
    }
}

impl Drop for Search<'_> {
    fn drop(&mut self) {
        self.retire();
    }
}

impl Worker<'_> {
    fn start() -> io::Result<Self> {
        let (commands, requests) = mpsc::sync_channel::<WorkBatch>(1);
        let (result_sender, results) = async_mpsc::channel(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let job_cancelled = cancelled.clone();
        let thread = thread::Builder::new()
            .name("gnunet-nse-search".into())
            .spawn(move || {
                // Closing the result channel signals that scratch has been released.
                let completions = result_sender;
                let mut scratch = Vec::new();
                while let Ok(batch) = requests.recv() {
                    let result = evaluate(batch, &mut scratch, &job_cancelled);
                    if completions.blocking_send(result).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            live: Some(Live {
                commands,
                phase: Phase::Idle,
            }),
            results,
            thread,
            cancelled,
        })
    }

    fn retire(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.live = None;
    }
}

fn evaluate(batch: WorkBatch, scratch: &mut Vec<ProofBlock>, cancelled: &AtomicBool) -> Evaluation {
    let check = || {
        if cancelled.load(Ordering::Acquire) {
            Err(ProtocolError::Cancelled)
        } else {
            Ok(())
        }
    };
    check()?;
    let blocks = batch.memory_blocks();
    batch.evaluate(super::proof_scratch(scratch, blocks)?, check)
}

#[cfg(test)]
mod tests {
    use super::{Error, ProtocolError, Search};
    use gnunet_nse::{
        crypto::WorkBits,
        owner::{Config, Instance, ProofRecovery, Service, WorkProgress},
    };
    use std::{
        future::poll_fn,
        task::{Context, Poll, Waker},
    };

    fn searching(instance: &mut Instance) -> Result<Service<'_, 0, 0>, ProtocolError> {
        let mut service = Service::<0, 0>::new(
            instance,
            Config {
                work_bits: WorkBits::new(0)?,
                ..Config::default()
            },
        )?;
        let barrier = service.begin_identity_change()?;
        service.finish_identity_change_durable(
            &barrier,
            [1; 32],
            ProofRecovery::Checkpoint(7),
            1,
            &mut [],
        )?;
        Ok(service)
    }

    #[tokio::test]
    async fn clock_refusal_retains_completed_work() -> Result<(), Box<dyn std::error::Error>> {
        let mut instance = Instance::new();
        let mut service = searching(&mut instance)?;
        let request = service.work_request().ok_or("missing proof work")?;
        let mut search = Search::default();
        search.submit(request, service.prepare_work(&request, 1)?)?;

        let refused =
            poll_fn(|cx| search.poll_result(cx, || Err(Error::Clock(ProtocolError::Capacity))))
                .await;
        assert!(matches!(
            refused,
            Err(Error::Clock(ProtocolError::Capacity))
        ));
        assert!(!search.ready_for_work());
        assert_eq!(service.work_request(), Some(request));

        let recovered = search.poll_result(&mut Context::from_waker(Waker::noop()), || Ok(2));
        let Poll::Ready(Ok((evaluated, at))) = recovered else {
            return Err("completed work should be ready as soon as the clock recovers".into());
        };
        assert_eq!(at, 2);
        assert_eq!(evaluated.request, request);
        assert_eq!(
            service.complete_work(&evaluated.request, evaluated.work, at)?,
            WorkProgress::Found(7_u64.to_be_bytes())
        );
        search.stop()?;
        Ok(())
    }

    #[tokio::test]
    async fn retiring_worker_discards_its_result_before_replacement()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut instance = Instance::new();
        let mut service = searching(&mut instance)?;
        let request = service.work_request().ok_or("missing proof work")?;
        let mut search = Search::default();
        search.submit(request, service.prepare_work(&request, 1)?)?;
        search.retire();
        assert!(!search.ready_for_work());
        assert!(
            search
                .poll_result(&mut Context::from_waker(Waker::noop()), || Ok(1))
                .is_pending()
        );
        poll_fn(|cx| search.poll_retirement(cx)).await?;
        assert!(search.ready_for_work());

        search.submit(request, service.prepare_work(&request, 1)?)?;
        let (evaluated, at) = poll_fn(|cx| search.poll_result(cx, || Ok(1))).await?;
        assert_eq!(
            service.complete_work(&evaluated.request, evaluated.work, at)?,
            WorkProgress::Found(7_u64.to_be_bytes())
        );
        search.stop()?;
        Ok(())
    }
}

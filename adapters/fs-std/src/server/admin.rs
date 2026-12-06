//! Native FS admin transitions over original owners.
use super::index_worker::ListEntry;
use super::*;

pub(super) struct Admin<'id> {
    client: ClientId<'id>,
    phase: Phase,
}

enum Phase {
    Next(Option<[u8; 64]>),
    Waiting(Work),
    Ready(Completion),
}

enum Work {
    Register(Pending<()>),
    Remove(Pending<()>),
    List(Pending<Option<ListEntry>>),
}

enum Completion {
    Registered,
    Removed,
    List(Option<ListEntry>),
    RegistrationFailed(Arc<Error>),
    Failed(Arc<Error>),
}

impl Work {
    fn admitted(&self) -> bool {
        match self {
            Self::Register(job) | Self::Remove(job) => job.admitted(),
            Self::List(job) => job.admitted(),
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Completion> {
        match self {
            Self::Register(job) => job.poll(cx).map(|result| match result {
                Ok(()) => Completion::Registered,
                Err(error) if !error.fatal() => Completion::RegistrationFailed(error),
                Err(error) => Completion::Failed(error),
            }),
            Self::Remove(job) => job.poll(cx).map(|result| match result {
                Ok(()) => Completion::Removed,
                Err(error) => Completion::Failed(error),
            }),
            Self::List(job) => job.poll(cx).map(|result| match result {
                Ok(entry) => Completion::List(entry),
                Err(error) => Completion::Failed(error),
            }),
        }
    }
}

impl<'id> Admin<'id> {
    pub(super) fn register(client: ClientId<'id>, job: Pending<()>) -> Self {
        Self {
            client,
            phase: Phase::Waiting(Work::Register(job)),
        }
    }

    pub(super) fn remove(client: ClientId<'id>, job: Pending<()>) -> Self {
        Self {
            client,
            phase: Phase::Waiting(Work::Remove(job)),
        }
    }

    pub(super) fn list(client: ClientId<'id>) -> Self {
        Self {
            client,
            phase: Phase::Next(None),
        }
    }
}

impl<'id, 'slots, 'seen, S: StorePort, L: LocationSigner, R: PeerRouter>
    Server<'id, 'slots, 'seen, S, L, R>
{
    pub(super) fn poll_admin(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<()> {
        let Some(Admin { client, phase }) = self.admin.take() else {
            return Poll::Pending;
        };
        let connected = self.clients.contains(client);
        let retiring = self.closing || !connected;
        let output = match phase {
            Phase::Next(after) => {
                if retiring {
                    return Poll::Ready(());
                }
                if !self.ready(client) {
                    self.admin = Some(Admin {
                        client,
                        phase: Phase::Next(after),
                    });
                    return Poll::Pending;
                }
                match self.worker.next(after) {
                    Ok(job) => {
                        self.admin = Some(Admin {
                            client,
                            phase: Phase::Waiting(Work::List(job)),
                        });
                        cx.waker().wake_by_ref();
                    }
                    Err(error) => {
                        self.fault(Some(client.value()), error, observe);
                        self.close_client(client, observe);
                    }
                }
                return Poll::Ready(());
            }
            Phase::Waiting(mut work) => {
                // A parsed IPC request is not an admitted filesystem mutation.
                if retiring && !work.admitted() {
                    return Poll::Ready(());
                }
                match work.poll(cx) {
                    Poll::Ready(output) => output,
                    Poll::Pending => {
                        self.admin = Some(Admin {
                            client,
                            phase: Phase::Waiting(work),
                        });
                        return Poll::Pending;
                    }
                }
            }
            Phase::Ready(output) => output,
        };

        if !connected {
            if let Completion::Failed(error) | Completion::RegistrationFailed(error) = output {
                self.fault(Some(client.value()), error, observe);
            }
            return Poll::Ready(());
        }
        if !self.ready(client) {
            self.admin = Some(Admin {
                client,
                phase: Phase::Ready(output),
            });
            return Poll::Pending;
        }

        let response = match output {
            Completion::Registered => Response::IndexStarted,
            Completion::Removed => Response::Unindexed,
            Completion::List(None) => Response::IndexEnd,
            Completion::List(Some(entry)) => {
                match self.queue(client, entry.frame) {
                    Ok(()) => {
                        self.admin = Some(Admin {
                            client,
                            phase: Phase::Next(Some(entry.file_id)),
                        })
                    }
                    Err(error) => {
                        self.fault(Some(client.value()), error, observe);
                        self.close_client(client, observe);
                    }
                }
                return Poll::Ready(());
            }
            Completion::RegistrationFailed(error) => {
                let message = match error.as_ref() {
                    Error::Index(error) => error.message(),
                    _ => b"index registration refused",
                };
                self.fault(Some(client.value()), error, observe);
                Response::IndexFailed { message }
            }
            Completion::Failed(error) => {
                self.fault(Some(client.value()), error, observe);
                self.close_client(client, observe);
                return Poll::Ready(());
            }
        };
        self.queue_control_response(client, response, observe);
        Poll::Ready(())
    }

    fn queue_control_response(
        &mut self,
        client: ClientId<'id>,
        response: Response<'_>,
        observe: &mut impl FnMut(Event),
    ) {
        match self.clients.encode_response(client, response) {
            Ok(()) => self.clients.end_control(client),
            Err(error) => {
                self.fault(
                    Some(client.value()),
                    Arc::new(Error::Protocol(error)),
                    observe,
                );
                self.close_client(client, observe);
            }
        }
    }

    pub(super) fn poll_sign(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<()> {
        let Some(client) = self.sign_client else {
            return Poll::Pending;
        };
        if self.signed.is_none() {
            match self.signer.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(SignProgress::Activity)) => return Poll::Ready(()),
                Poll::Ready(Ok(SignProgress::Signed(value))) => self.signed = Some(value),
                Poll::Ready(Err(e)) => {
                    self.sign_client = None;
                    self.fault(Some(client.value()), Arc::new(Error::Port(e)), observe);
                    self.close_client(client, observe);
                    return Poll::Ready(());
                }
            }
        }
        if !self.clients.contains(client) {
            self.sign_client = None;
            self.signed = None;
            return Poll::Ready(());
        }
        if !self.ready(client) {
            return Poll::Pending;
        }
        let Some(location) = self.signed.take() else {
            return Poll::Pending;
        };
        self.sign_client = None;
        self.queue_control_response(
            client,
            Response::LocSignature {
                expiration: location.expiration(),
                signature: *location.signature().as_bytes(),
                peer: *location.peer().as_bytes(),
            },
            observe,
        );
        Poll::Ready(())
    }
}

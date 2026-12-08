//! Staged candidate preparation; socket and queue promotion share one commit.
use super::*;
use crate::communicator::EndpointPlanError;
impl<'id> Communicator<'id> {
    pub(super) fn take_burst_selection(&mut self) -> Result<(), super::super::Failure> {
        let port = self.burst.as_mut().ok_or(Error::Stale)?;
        let Active { command, phase } = port.active.take().ok_or(Error::Stale)?;
        let Phase::Running(mut owner) = phase else {
            port.active = Some(Active { command, phase });
            return Err(Error::Stale.into());
        };
        let selection = owner.take_selection().ok_or(Error::Stale)?;
        let end = owner.into_end().ok_or(Error::Stale)?;
        if !matches!(end.cause, native::Cause::Selected) {
            return Err(Error::Stale.into());
        }
        port.active = Some(Active {
            command,
            phase: Phase::Selected(Chosen {
                selection,
                scan: end.report,
            }),
        });
        Ok(())
    }
    fn reject_burst_candidate(
        &mut self,
        command: Command,
        scan: native::Report,
        reason: Refusal,
    ) -> Result<Option<Activity>, super::super::Failure> {
        self.burst.as_mut().ok_or(Error::Stale)?.active = Some(Active {
            command,
            phase: Phase::Retired(Retired {
                outcome: Outcome::Rejected { scan, reason },
                input: None,
            }),
        });
        self.burst_retired(None)
    }
    pub(super) fn handoff_burst(
        &mut self,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Option<Activity>, super::super::Failure> {
        if !self.room(2, 256) {
            return Ok(None);
        }
        let active = self
            .burst
            .as_ref()
            .and_then(|port| port.active.as_ref())
            .ok_or(Error::Stale)?;
        if Instant::now() >= active.command.hard {
            return self.burst_retired(Some(Error::Deadline));
        }
        let Phase::Selected(chosen) = &active.phase else {
            return Err(Error::Stale.into());
        };
        let peer = active.command.peer;
        let target = match super::super::PortableEndpoint::new(chosen.selection.remote) {
            Ok(target) => target,
            Err(error) => return self.burst_retired(Some(error)),
        };
        let default = matches!(&chosen.selection.socket, SelectedSocket::Default(_))
            .then_some(active.command.default);
        let existing =
            default.and_then(|index| self.endpoints.contact(peer, target.address(), Some(index)));
        if existing.is_some_and(|(_, endpoint)| endpoint.is_retiring()) {
            return Ok(None);
        }
        if existing.is_none() && self.endpoints.is_full() {
            return Ok(None);
        }
        let finish = frozen(4, transport::burst_finished)?;
        let Active { command, phase } = self
            .burst
            .as_mut()
            .ok_or(Error::Stale)?
            .active
            .take()
            .ok_or(Error::Stale)?;
        let Phase::Selected(Chosen { selection, scan }) = phase else {
            self.burst.as_mut().ok_or(Error::Stale)?.active = Some(Active { command, phase });
            return Err(Error::Stale.into());
        };
        let default_socket = self
            .sockets
            .defaults()
            .get(command.default)
            .ok_or(Error::Stale)?;
        // The selected owner stays local until every provider/bound check has
        // passed. A refusal drops it without publishing an endpoint or frame.
        let staged_scan = match selection.socket {
            SelectedSocket::Default(_clone) => None,
            SelectedSocket::Scan(actual) => {
                match DatagramSocket::adopt_scan(actual, default_socket) {
                    Ok(socket) => Some(socket),
                    Err(error) => {
                        return self.reject_burst_candidate(command, scan, Refusal::Socket(error));
                    }
                }
            }
        };
        let target = match staged_scan
            .as_ref()
            .unwrap_or(default_socket)
            .portable_target(target)
        {
            Ok(target) => target,
            Err(error) => {
                return self.reject_burst_candidate(command, scan, Refusal::Protocol(error));
            }
        };
        let context = self.endpoint_context(now);
        let (index, promotion) = if let Some(socket) = staged_scan {
            let entry = match self.sockets.reserve_scan() {
                Ok(entry) => entry,
                Err(error) => {
                    drop(socket);
                    return self.reject_burst_candidate(command, scan, Refusal::Protocol(error));
                }
            };
            (entry.index(), Some((entry, socket)))
        } else {
            (command.default, None)
        };
        let path = Path {
            peer,
            target,
            socket: index,
        };
        let plan = match self.endpoints.prepare(path, context, classify) {
            Ok(plan) => plan,
            Err(EndpointPlanError::Protocol(error)) => {
                drop(promotion);
                return self.reject_burst_candidate(command, scan, Refusal::Protocol(error));
            }
            Err(EndpointPlanError::Classification(error)) => {
                drop(promotion);
                return self.reject_burst_candidate(command, scan, Refusal::Classification(error));
            }
        };
        if Instant::now() >= command.hard {
            drop(plan);
            drop(promotion);
            return self.reject_burst_candidate(command, scan, Refusal::Protocol(Error::Deadline));
        }
        // Install the reserved owner and its initial read interest before
        // committing the endpoint. Neither is driven until this step returns.
        let promoted = promotion.is_some();
        if let Some((entry, socket)) = promotion
            && let Err(error) = entry.install(socket)
        {
            return self.reject_burst_candidate(command, scan, Refusal::Protocol(error));
        }
        let committed = match plan {
            EndpointAdmission::New(plan) => self.commit_endpoint(plan),
            EndpointAdmission::Live => Ok(()),
            EndpointAdmission::Retiring => Err(Error::Stale),
        };
        if let Err(error) = committed {
            if promoted {
                self.sockets.remove_scan(index);
            }
            return Err(error.into());
        }
        self.push(finish, Origin::Effect)?;
        let completion = Publication {
            source: self.publication_source.clone(),
            sequence: self.next_effect,
        };
        let port = self.burst.as_mut().ok_or(Error::Stale)?;
        port.fence = Some(self.next_effect);
        port.report = Some(command.report(Outcome::Installed { scan, completion }));
        Ok(Some(Activity::Burst))
    }
}
